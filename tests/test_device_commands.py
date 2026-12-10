"""Internal device ownership for the stop-timer command (`P2-T11`)."""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
from neatsprint_lib.errors import ApiError

from neatsprint_monitoring.api.internal import _require_device_owner


def _device(**overrides: object) -> SimpleNamespace:
    values: dict[str, object] = {
        "id": uuid4(),
        "tenant_id": uuid4(),
        "user_id": uuid4(),
        "status": "ACTIVE",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_a_device_of_the_same_user_and_tenant_is_accepted() -> None:
    device = _device()
    assert (
        _require_device_owner(device, tenant_id=device.tenant_id, user_id=device.user_id)
        is device
    )


def test_another_users_device_is_not_found() -> None:
    device = _device()
    with pytest.raises(ApiError) as caught:
        _require_device_owner(device, tenant_id=device.tenant_id, user_id=uuid4())
    assert caught.value.status == 404


def test_a_device_from_another_tenant_is_not_found() -> None:
    device = _device()
    with pytest.raises(ApiError) as caught:
        _require_device_owner(device, tenant_id=uuid4(), user_id=device.user_id)
    assert caught.value.status == 404


def test_a_missing_device_is_not_found() -> None:
    with pytest.raises(ApiError) as caught:
        _require_device_owner(None, tenant_id=uuid4(), user_id=uuid4())
    assert caught.value.status == 404
