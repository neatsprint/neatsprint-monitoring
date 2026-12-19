"""Tenant timezone lookup for monitoring date ranges."""

from __future__ import annotations

from datetime import UTC
from types import SimpleNamespace
from uuid import uuid4
from zoneinfo import ZoneInfo

import httpx
import pytest

from neatsprint_monitoring.services import tenant_time

TENANT = uuid4()


def _request(token: str | None) -> SimpleNamespace:
    return SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                settings=SimpleNamespace(
                    bootstrap_token=token,
                    service_token=None,
                    core_internal_url="http://neatsprint-core:8000",
                )
            )
        )
    )


def _use_transport(monkeypatch: pytest.MonkeyPatch, handler: object) -> None:
    real_client = httpx.AsyncClient

    def _client(**kwargs: object) -> httpx.AsyncClient:
        return real_client(transport=httpx.MockTransport(handler), **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(tenant_time.httpx, "AsyncClient", _client)


async def test_tenant_timezone_is_used_and_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    tenant_time.clear_cache()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.headers.get("X-Bootstrap-Token") == "bootstrap-token"
        return httpx.Response(200, json={"data": {"timezone": "Asia/Colombo"}})

    _use_transport(monkeypatch, handler)
    assert await tenant_time.tenant_timezone(_request("bootstrap-token"), TENANT) == ZoneInfo(
        "Asia/Colombo"
    )
    assert await tenant_time.tenant_timezone(_request("bootstrap-token"), TENANT) == ZoneInfo(
        "Asia/Colombo"
    )
    assert calls == 1


async def test_tenant_timezone_falls_back_to_utc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_time.clear_cache()
    _use_transport(
        monkeypatch,
        lambda request: httpx.Response(503, json={"code": "dependency_unavailable"}),
    )
    assert await tenant_time.tenant_timezone(_request("bootstrap-token"), TENANT) == UTC


async def test_invalid_tenant_timezone_falls_back_to_utc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_time.clear_cache()
    _use_transport(
        monkeypatch,
        lambda request: httpx.Response(200, json={"data": {"timezone": "Not/AZone"}}),
    )
    assert await tenant_time.tenant_timezone(_request("bootstrap-token"), TENANT) == UTC
