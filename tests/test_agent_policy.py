from __future__ import annotations

from types import SimpleNamespace
from uuid import UUID, uuid4

import httpx
import pytest
from neatsprint_lib.errors import ApiError

from neatsprint_monitoring.services import agent_policy


def _payload(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "agent_version": "1.0.0",
        "tenant_min_version": "1.2.0",
        "enforce_tenant_version": False,
        "platform_min_version": None,
        "effective_min_version": "1.2.0",
        "status": "LOG_ONLY",
        "enforced": False,
        "allowed": True,
        "require_managed_devices": False,
    }
    values.update(overrides)
    return values


def _request() -> SimpleNamespace:
    return SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                settings=SimpleNamespace(
                    core_internal_url="http://neatsprint-core:8000",
                    iam_internal_url="http://neatsprint-iam:8000",
                    bootstrap_token="bootstrap",
                    service_token="service",
                )
            )
        ),
        state_obj=None,
    )


class _Response:
    def __init__(self, status_code: int, payload: dict[str, object]) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict[str, object]:
        return self._payload


class _Client:
    def __init__(self, response: _Response) -> None:
        self.response = response
        self.calls: list[tuple[str, str, dict[str, object]]] = []

    async def __aenter__(self) -> _Client:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False

    async def get(self, url: str, **kwargs: object) -> _Response:
        self.calls.append(("GET", url, kwargs))
        return self.response

    async def post(self, url: str, **kwargs: object) -> _Response:
        self.calls.append(("POST", url, kwargs))
        return self.response


async def test_fetch_policy_returns_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _Client(_Response(200, {"data": _payload()}))
    monkeypatch.setattr(agent_policy.httpx, "AsyncClient", lambda *a, **k: client)
    request = _request()
    tenant_id = uuid4()
    decision = await agent_policy.fetch_policy(request, tenant_id, "1.0.0")  # type: ignore[arg-type]
    assert decision.status == "LOG_ONLY"
    assert decision.allowed is True
    assert decision.audit_action == "agent.policy_logged"
    method, url, kwargs = client.calls[0]
    assert method == "GET"
    assert url == f"http://neatsprint-core:8000/internal/tenants/{tenant_id}/agent-policy"
    assert kwargs["params"] == {"agent_version": "1.0.0"}
    assert kwargs["headers"] == {"X-Bootstrap-Token": "bootstrap"}


async def test_fetch_policy_maps_dependency_failure_to_503(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Broken:
        async def __aenter__(self) -> _Broken:
            return self

        async def __aexit__(self, *exc: object) -> bool:
            return False

        async def get(self, *args: object, **kwargs: object) -> _Response:
            raise httpx.ConnectError("down")

    monkeypatch.setattr(agent_policy.httpx, "AsyncClient", lambda *a, **k: _Broken())
    with pytest.raises(ApiError) as error:
        await agent_policy.fetch_policy(_request(), uuid4(), "1.0.0")  # type: ignore[arg-type]
    assert error.value.code == "dependency_unavailable"
    assert error.value.status == 503


def test_decision_transitions_and_upgrade_error() -> None:
    decision = agent_policy.PolicyDecision.from_payload(_payload())
    assert decision.tenant_min_version == "1.2.0"
    assert decision.enforce_tenant_version is False
    assert decision.require_managed_devices is False
    assert decision.after_payload("monitor.session.start")["status"] == "LOG_ONLY"
    managed = agent_policy.PolicyDecision.from_payload(_payload(require_managed_devices=True))
    assert managed.require_managed_devices is True
    assert managed.after_payload("monitor.session.start")["require_managed_devices"] is True

    assert agent_policy.transition_is_notable(None, "LOG_ONLY") is True
    assert agent_policy.transition_is_notable("LOG_ONLY", "LOG_ONLY") is False
    assert agent_policy.transition_is_notable("LOG_ONLY", "UPGRADE_REQUIRED") is True
    assert agent_policy.transition_is_notable("UPGRADE_REQUIRED", "COMPLIANT") is True
    assert agent_policy.transition_is_notable("COMPLIANT", "NOT_CONFIGURED") is False

    blocked = agent_policy.PolicyDecision.from_payload(
        _payload(status="UPGRADE_REQUIRED", enforced=True, allowed=False)
    )
    assert blocked.audit_action == "agent.policy_blocked"
    error = agent_policy.upgrade_error(blocked)
    assert error.status == 426
    assert error.code == "agent_upgrade_required"
    assert "1.2.0" in (error.detail or "")


async def test_apply_device_policy_records_transition_once_and_audits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audits: list[dict[str, object]] = []
    events: list[dict[str, object]] = []

    async def fake_send_audit(request, *, principal, device_id, action, decision):
        audits.append(
            {
                "device_id": device_id,
                "action": decision.audit_action,
                "request_action": action,
                "status": decision.status,
            }
        )

    def fake_enqueue(session, **kwargs):
        events.append(kwargs)

    monkeypatch.setattr(agent_policy, "send_audit", fake_send_audit)
    monkeypatch.setattr(agent_policy, "enqueue", fake_enqueue)
    request = SimpleNamespace(state=SimpleNamespace(request_id="req-1"))
    principal = SimpleNamespace(tenant_id=UUID(int=1), user_id=UUID(int=2))
    device = SimpleNamespace(
        id=UUID(int=3), policy_state=None, policy_checked_at=None, agent_version=None
    )
    decision = agent_policy.PolicyDecision.from_payload(_payload())
    recorded = await agent_policy.apply_device_policy(
        None,  # type: ignore[arg-type]
        request,  # type: ignore[arg-type]
        principal=principal,  # type: ignore[arg-type]
        device=device,
        action="monitor.session.start",
        decision=decision,
        now="now",
    )
    assert recorded is True
    assert device.policy_state == "LOG_ONLY"
    assert device.agent_version == "1.0.0"
    assert events[0]["event_type"] == "agent.policy_logged"
    assert audits[0]["action"] == "agent.policy_logged"

    again = await agent_policy.apply_device_policy(
        None,  # type: ignore[arg-type]
        request,  # type: ignore[arg-type]
        principal=principal,  # type: ignore[arg-type]
        device=device,
        action="monitor.session.heartbeat",
        decision=decision,
        now="later",
    )
    assert again is False
    assert len(events) == 1 and len(audits) == 1
