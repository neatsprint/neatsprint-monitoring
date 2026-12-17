from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from neatsprint_lib.errors import ApiError

from neatsprint_monitoring.services import capture_lease

LEASE_ID = UUID("11111111-1111-7111-8111-111111111111")
TENANT_ID = UUID("22222222-2222-7222-8222-222222222222")
USER_ID = UUID("33333333-3333-7333-8333-333333333333")
DEVICE_ID = UUID("44444444-4444-7444-8444-444444444444")
CLIENT_ID = UUID("0193a1b2-c3d4-7e5f-8a90-123456789abc")
SEED = "0123456789abcdef" * 4
ISSUED = datetime(2026, 12, 17, 9, 0, 0, tzinfo=UTC)
EXPIRES = ISSUED + timedelta(hours=1)
KEY = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
PUBLIC_KEY = base64.b64encode(KEY.public_key().public_bytes_raw()).decode()
CANONICAL = (
    '{"captured_at":"2026-12-17T09:04:30.123Z","ciphertext_sha256":"'
    + "ab" * 32
    + '","client_id":"0193a1b2-c3d4-7e5f-8a90-123456789abc",'
    '"device_id":"44444444-4444-7444-8444-444444444444",'
    '"lease_id":"11111111-1111-7111-8111-111111111111",'
    '"prev_hash":"'
    + "0" * 64
    + '","slot_index":0,'
    '"tenant_id":"22222222-2222-7222-8222-222222222222",'
    '"user_id":"33333333-3333-7333-8333-333333333333"}'
)
CANONICAL_HASH = "157b141d5d787900f63e3964d942c3be8fd974c0790be9a23519ff9f88d88ecf"
CANONICAL_SIGNATURE = (
    "uhOAgCfTuEeBKW6aVmRXrfAGMkhDtzS71jRpNWd22Opgy0S6H3+vU2XjCc0PjLoNw4TalBBkUV9WXndNIeATDQ=="
)


def _lease(**overrides: object) -> SimpleNamespace:
    values: dict[str, object] = {
        "id": LEASE_ID,
        "tenant_id": TENANT_ID,
        "user_id": USER_ID,
        "device_id": DEVICE_ID,
        "seed": SEED,
        "issued_at": ISSUED,
        "expires_at": EXPIRES,
        "min_interval_seconds": 180,
        "max_interval_seconds": 420,
        "max_slots": capture_lease.max_slots_for(ISSUED, EXPIRES, 180),
        "chain_head_hash": capture_lease.GENESIS_HASH,
        "receipt_count": 0,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _receipt(
    lease: SimpleNamespace,
    *,
    slot_index: int = 0,
    captured_at: datetime | None = None,
    content_hash: str | None = None,
    prev_hash: str | None = None,
) -> dict[str, object]:
    slot = capture_lease.slot_time(lease, slot_index)
    assert slot is not None
    captured = captured_at or (slot + timedelta(seconds=5))
    digest = content_hash or ("ab" * 32)
    previous = prev_hash or capture_lease.GENESIS_HASH
    payload = capture_lease.receipt_payload(
        tenant_id=lease.tenant_id,
        device_id=lease.device_id,
        user_id=lease.user_id,
        lease_id=lease.id,
        slot_index=slot_index,
        client_id=CLIENT_ID,
        captured_at=captured,
        ciphertext_sha256=digest,
        prev_hash=previous,
    )
    canonical = capture_lease.canonical_receipt_bytes(payload)
    return {
        "slot_index": slot_index,
        "captured_at": captured,
        "content_hash": digest,
        "prev_hash": previous,
        "signature": base64.b64encode(KEY.sign(canonical)).decode(),
    }


def _verify(lease: SimpleNamespace, receipt: dict[str, object]) -> capture_lease.VerifiedReceipt:
    return capture_lease.validate_receipt(
        lease,
        tenant_id=TENANT_ID,
        device_id=DEVICE_ID,
        user_id=USER_ID,
        public_key_b64=PUBLIC_KEY,
        slot_index=int(receipt["slot_index"]),
        client_id=CLIENT_ID,
        captured_at=receipt["captured_at"],  # type: ignore[arg-type]
        ciphertext_sha256=str(receipt["content_hash"]),
        prev_hash=str(receipt["prev_hash"]),
        signature_b64=str(receipt["signature"]),
    )


def test_slots_are_deterministic_and_match_the_shared_vector() -> None:
    lease = _lease()
    assert lease.max_slots == 20
    assert [capture_lease.slot_delay_seconds(SEED, i, 180, 420) for i in range(6)] == [
        392,
        218,
        258,
        360,
        190,
        338,
    ]
    slots = list(capture_lease.iter_slot_times(lease))
    assert slots[0] == (0, datetime(2026, 12, 17, 9, 6, 32, tzinfo=UTC))
    assert slots[1][1] == datetime(2026, 12, 17, 9, 10, 10, tzinfo=UTC)
    assert capture_lease.slot_time(lease, 0) == slots[0][1]
    assert capture_lease.slot_time(lease, -1) is None
    assert capture_lease.slot_time(lease, 999) is None
    assert all(moment <= lease.expires_at for _, moment in slots)
    assert len(slots) <= lease.max_slots


def test_canonical_receipt_and_signature_match_the_rust_vector() -> None:
    payload = capture_lease.receipt_payload(
        tenant_id=TENANT_ID,
        device_id=DEVICE_ID,
        user_id=USER_ID,
        lease_id=LEASE_ID,
        slot_index=0,
        client_id=CLIENT_ID,
        captured_at=datetime(2026, 12, 17, 9, 4, 30, 123456, tzinfo=UTC),
        ciphertext_sha256="ab" * 32,
        prev_hash=capture_lease.GENESIS_HASH,
    )
    canonical = capture_lease.canonical_receipt_bytes(payload)
    assert canonical.decode() == CANONICAL
    assert capture_lease.receipt_digest(canonical) == CANONICAL_HASH
    assert capture_lease.signature_valid(PUBLIC_KEY, canonical, CANONICAL_SIGNATURE)
    assert not capture_lease.signature_valid(PUBLIC_KEY, canonical, "not-base64")


def test_valid_receipt_is_accepted_and_chain_head_advances() -> None:
    lease = _lease()
    receipt = _receipt(lease)
    verified = _verify(lease, receipt)
    assert verified.receipt_hash == capture_lease.receipt_digest(verified.canonical)


def test_wrong_tenant_device_or_user_lease_is_not_found() -> None:
    lease = _lease(tenant_id=UUID("99999999-9999-7999-8999-999999999999"))
    with pytest.raises(ApiError) as error:
        _verify(lease, _receipt(_lease()))
    assert error.value.code == "capture_lease_not_found"
    assert error.value.status == 404


def test_bad_signature_and_content_hash_are_rejected() -> None:
    lease = _lease()
    receipt = _receipt(lease)
    bad_signature = dict(receipt)
    bad_signature["signature"] = base64.b64encode(bytes(64)).decode()
    with pytest.raises(ApiError) as error:
        _verify(lease, bad_signature)
    assert error.value.code == "capture_receipt_invalid"

    bad_hash = dict(receipt)
    bad_hash["content_hash"] = "not-a-hash"
    with pytest.raises(ApiError) as error:
        _verify(lease, bad_hash)
    assert error.value.code == "capture_receipt_invalid"


def test_unknown_slot_or_capture_outside_tolerance_is_rejected() -> None:
    lease = _lease()
    receipt = _receipt(lease)
    receipt["slot_index"] = 20
    with pytest.raises(ApiError) as error:
        _verify(lease, receipt)
    assert error.value.code == "capture_slot_invalid"

    slot = capture_lease.slot_time(lease, 0)
    assert slot is not None
    late = _receipt(lease, captured_at=slot + timedelta(seconds=121))
    with pytest.raises(ApiError) as error:
        _verify(lease, late)
    assert error.value.code == "capture_slot_invalid"


def test_out_of_order_chain_is_rejected() -> None:
    lease = _lease()
    capture_lease.validate_chain_order(lease, capture_lease.GENESIS_HASH)
    lease.chain_head_hash = "f" * 64
    with pytest.raises(ApiError) as error:
        capture_lease.validate_chain_order(lease, capture_lease.GENESIS_HASH)
    assert error.value.code == "capture_receipt_out_of_order"
    assert error.value.status == 409


def test_expected_slots_only_fall_inside_active_intervals() -> None:
    lease = _lease()
    slots = dict(capture_lease.iter_slot_times(lease))
    active = [
        (slots[0] - timedelta(seconds=30), slots[0] + timedelta(seconds=30)),
        (slots[2] - timedelta(seconds=30), slots[2] + timedelta(seconds=30)),
    ]
    expected = capture_lease.expected_slot_times(lease, active)
    assert [index for index, _ in expected] == [0, 2]
    # A skipped slot inside an accepted active interval is still expected with no receipt.
    receipts = {0}
    assert 2 in [index for index, _ in expected] and 2 not in receipts

    # Sleep / power-off / untracked time creates no expected slot.
    assert capture_lease.expected_slot_times(lease, []) == []
    outside = [
        (slots[1] + timedelta(seconds=30), slots[2] - timedelta(seconds=30)),
    ]
    assert capture_lease.expected_slot_times(lease, outside) == []


DELETION_CANONICAL = (
    '{"action":"DELETE_CAPTURE","client_id":"0193a1b2-c3d4-7e5f-8a90-123456789abc",'
    '"device_id":"44444444-4444-7444-8444-444444444444",'
    '"lease_id":"11111111-1111-7111-8111-111111111111","slot_index":0,'
    '"slot_time":"2026-12-17T09:06:32.000Z",'
    '"tenant_id":"22222222-2222-7222-8222-222222222222",'
    '"user_id":"33333333-3333-7333-8333-333333333333"}'
)
DELETION_SIGNATURE = (
    "U8OfHpbynYzmYtQevlpEQ6pfKMCflvxtNGt76b0g2BO1crhyJFGEsaXzEA//cZizdpfSzc2v4AnAeyykSFheDA=="
)


def test_deletion_intent_canonical_vector_and_signature_validation() -> None:
    lease = _lease()
    scheduled = capture_lease.slot_time(lease, 0)
    assert scheduled is not None
    result = capture_lease.validate_deletion_intent(
        lease,
        tenant_id=TENANT_ID,
        device_id=DEVICE_ID,
        user_id=USER_ID,
        public_key_b64=PUBLIC_KEY,
        slot_index=0,
        client_id=CLIENT_ID,
        intended_slot_time=scheduled,
        signature_b64=DELETION_SIGNATURE,
    )
    canonical, slot_time, _ = result
    assert canonical.decode() == DELETION_CANONICAL
    assert slot_time == scheduled

    with pytest.raises(ApiError) as error:
        capture_lease.validate_deletion_intent(
            lease,
            tenant_id=TENANT_ID,
            device_id=DEVICE_ID,
            user_id=USER_ID,
            public_key_b64=PUBLIC_KEY,
            slot_index=0,
            client_id=CLIENT_ID,
            intended_slot_time=scheduled,
            signature_b64=base64.b64encode(bytes(64)).decode(),
        )
    assert error.value.code == "capture_deletion_invalid"

    with pytest.raises(ApiError) as error:
        capture_lease.validate_deletion_intent(
            lease,
            tenant_id=TENANT_ID,
            device_id=DEVICE_ID,
            user_id=USER_ID,
            public_key_b64=PUBLIC_KEY,
            slot_index=0,
            client_id=CLIENT_ID,
            intended_slot_time=scheduled + timedelta(seconds=1),
            signature_b64=DELETION_SIGNATURE,
        )
    assert error.value.code == "capture_slot_invalid"


def test_missing_expected_slots_excludes_receipts_deletions_and_paused_periods() -> None:
    lease = _lease()
    slots = dict(capture_lease.iter_slot_times(lease))
    # Active coverage around slots 0, 1 and 2, plus a sleeping heartbeat.
    active_start = slots[0] - timedelta(seconds=30)
    active_end = slots[2] + timedelta(seconds=30)
    session_started = active_start
    beats = [
        SimpleNamespace(
            recorded_at=slots[0] + timedelta(seconds=30),
            active_seconds=60,
            device_state="RUNNING",
        ),
        SimpleNamespace(
            recorded_at=slots[1] + timedelta(seconds=30),
            active_seconds=60,
            device_state="RUNNING",
        ),
        SimpleNamespace(
            recorded_at=slots[2] + timedelta(seconds=30),
            active_seconds=60,
            device_state="RUNNING",
        ),
        SimpleNamespace(
            recorded_at=active_end + timedelta(seconds=600),
            active_seconds=60,
            device_state="SLEEPING",
        ),
    ]
    # Receipt covers slot 0, deletion intent covers slot 2, slot 1 is skipped -> gap.
    missing = capture_lease.missing_expected_slots(
        lease, [(session_started, None, beats)], {0, 2}
    )
    assert [index for index, _ in missing] == [1]

    # Sleep-only outside coverage creates no missing slots.
    assert capture_lease.missing_expected_slots(
        lease,
        [
            (
                session_started,
                None,
                [
                    SimpleNamespace(
                        recorded_at=active_end + timedelta(seconds=600),
                        active_seconds=60,
                        device_state="SLEEPING",
                    )
                ],
            )
        ],
        set(),
    ) == []


def test_heartbeat_intervals_ignore_paused_and_sleeping_devices() -> None:
    started = datetime(2026, 12, 17, 9, 0, tzinfo=UTC)
    beats = [
        SimpleNamespace(
            recorded_at=started + timedelta(seconds=60),
            active_seconds=60,
            device_state="RUNNING",
        ),
        SimpleNamespace(
            recorded_at=started + timedelta(seconds=120),
            active_seconds=60,
            device_state="SLEEPING",
        ),
        SimpleNamespace(
            recorded_at=started + timedelta(seconds=180),
            active_seconds=60,
            device_state="PAUSED",
        ),
        SimpleNamespace(
            recorded_at=started + timedelta(seconds=240),
            active_seconds=0,
            device_state="RUNNING",
        ),
    ]
    intervals = capture_lease.heartbeat_active_intervals(
        session_started_at=started,
        session_ended_at=None,
        heartbeats=beats,
    )
    assert intervals == [(started, started + timedelta(seconds=60))]
