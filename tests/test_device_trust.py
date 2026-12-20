from __future__ import annotations

from types import SimpleNamespace

import pytest
from neatsprint_lib.errors import ApiError

from neatsprint_monitoring.services import device_trust


def _device(trust_level: str | None = "STANDARD") -> SimpleNamespace:
    return SimpleNamespace(id="device-1", trust_level=trust_level)


def test_managed_devices_are_accepted_when_required() -> None:
    device_trust.enforce_managed_device(_device("MANAGED"), required=True)
    device_trust.enforce_managed_device(_device("STANDARD"), required=False)


def test_standard_or_missing_device_is_rejected_when_managed_is_required() -> None:
    for device in (_device("STANDARD"), _device(None), None):
        with pytest.raises(ApiError) as error:
            device_trust.enforce_managed_device(device, required=True)
        assert error.value.status == 403
        assert error.value.code == "managed_device_required"


def test_attestation_hook_is_reserved_and_never_accepts_evidence_in_phase_one() -> None:
    without = device_trust.evaluate_attestation()
    assert without.accepted is False
    assert without.trust_level == "STANDARD"
    supplied = device_trust.evaluate_attestation({"quote": "not-verified"})
    assert supplied.accepted is False
    assert supplied.trust_level == "ATTESTED"
    assert supplied.reason == "ATTESTATION_NOT_IMPLEMENTED"


def test_reserved_attested_level_is_recognised_but_never_issued() -> None:
    assert device_trust.device_is_managed(_device("ATTESTED")) is True
    assert device_trust.device_is_managed(_device("MANAGED")) is True
    assert device_trust.device_is_managed(_device("STANDARD")) is False
    assert device_trust.TrustLevel.ATTESTED.value == "ATTESTED"
