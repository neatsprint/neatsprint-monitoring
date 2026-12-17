"""Server-issued capture leases, deterministic slots and signed receipts (ADR-049).

A lease is the server's schedule for a device. Slot times are derived from the lease seed so
both the desktop agent and Monitoring compute the same schedule without trusting the agent to
choose capture intervals. Expected slots only exist inside awake, actively tracked intervals;
sleep, power-off, lock and untracked periods produce no expectations.

Receipts are metadata-only: a device-key signature over canonical JSON binds tenant, device, user,
lease, slot, client capture id, capture time, uploaded content hash and the previous receipt hash.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from neatsprint_lib.errors import ApiError

SLOT_DOMAIN = b"neatsprint-capture-slot-v1"
GENESIS_HASH = "0" * 64
SLOT_TOLERANCE_SECONDS = 120
PAUSED_DEVICE_STATES = frozenset(
    {"PAUSED", "IDLE", "IDLE_SKIPPED", "LOCKED", "SLEEPING", "HIBERNATING", "OFF"}
)


class HeartbeatLike(Protocol):
    recorded_at: datetime
    active_seconds: int
    device_state: str | None


class LeaseLike(Protocol):
    tenant_id: UUID
    user_id: UUID
    device_id: UUID
    id: UUID
    seed: str
    issued_at: datetime
    expires_at: datetime
    min_interval_seconds: int
    max_interval_seconds: int
    max_slots: int
    chain_head_hash: str
    receipt_count: int


@dataclass(frozen=True)
class VerifiedReceipt:
    canonical: bytes
    receipt_hash: str
    captured_at: datetime


def new_seed() -> str:
    """A 256-bit random lease seed encoded as lowercase hex."""

    return secrets.token_hex(32)


def max_slots_for(issued_at: datetime, expires_at: datetime, min_interval_seconds: int) -> int:
    duration = max(0.0, (expires_at - issued_at).total_seconds())
    interval = max(1, int(min_interval_seconds))
    return max(1, int(duration) // interval)


def _seed_bytes(seed_hex: str) -> bytes:
    try:
        raw = bytes.fromhex(seed_hex)
    except ValueError as exc:
        raise ApiError(500, "lease_seed_invalid", "The capture lease seed is malformed.") from exc
    if len(raw) != 32:
        raise ApiError(500, "lease_seed_invalid", "The capture lease seed is malformed.")
    return raw


def slot_delay_seconds(
    seed_hex: str, slot_index: int, min_interval_seconds: int, max_interval_seconds: int
) -> int:
    """Delay between the previous slot and ``slot_index`` (matches the Rust agent)."""

    if slot_index < 0:
        raise ValueError("slot_index must be non-negative")
    low = max(1, int(min_interval_seconds))
    high = max(low, int(max_interval_seconds))
    digest = hashlib.sha256(
        SLOT_DOMAIN + _seed_bytes(seed_hex) + int(slot_index).to_bytes(8, "big")
    ).digest()
    span = high - low + 1
    return low + (int.from_bytes(digest[:8], "big") % span)


def iter_slot_times(lease: LeaseLike) -> Iterator[tuple[int, datetime]]:
    """Yield ``(slot_index, scheduled_at)`` for schedule entries inside the lease window."""

    cursor = lease.issued_at.astimezone(UTC)
    expires = lease.expires_at.astimezone(UTC)
    for index in range(max(0, int(lease.max_slots))):
        delay = slot_delay_seconds(
            lease.seed,
            index,
            lease.min_interval_seconds,
            lease.max_interval_seconds,
        )
        cursor = cursor + timedelta(seconds=delay)
        if cursor > expires:
            break
        yield index, cursor


def slot_time(lease: LeaseLike, slot_index: int) -> datetime | None:
    """The deterministic time for one slot index, or ``None`` when it is outside the lease."""

    if slot_index < 0 or slot_index >= int(lease.max_slots):
        return None
    found: datetime | None = None
    for index, moment in iter_slot_times(lease):
        if index == slot_index:
            found = moment
        if index >= slot_index:
            break
    return found


def canonical_captured_at(captured_at: datetime) -> str:
    """UTC RFC3339 with millisecond precision (the exact form signed by receipts)."""

    moment = (
        captured_at.replace(tzinfo=UTC)
        if captured_at.tzinfo is None
        else captured_at.astimezone(UTC)
    )
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def receipt_payload(
    *,
    tenant_id: UUID,
    device_id: UUID,
    user_id: UUID,
    lease_id: UUID,
    slot_index: int,
    client_id: UUID,
    captured_at: datetime,
    ciphertext_sha256: str,
    prev_hash: str,
) -> dict[str, object]:
    return {
        "captured_at": canonical_captured_at(captured_at),
        "ciphertext_sha256": ciphertext_sha256,
        "client_id": str(client_id),
        "device_id": str(device_id),
        "lease_id": str(lease_id),
        "prev_hash": prev_hash,
        "slot_index": int(slot_index),
        "tenant_id": str(tenant_id),
        "user_id": str(user_id),
    }


def canonical_receipt_bytes(payload: dict[str, object]) -> bytes:
    """Canonical JSON: sorted keys, compact separators, ASCII."""

    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def receipt_digest(canonical: bytes) -> str:
    return hashlib.sha256(canonical).hexdigest()


def signature_valid(public_key_b64: str, canonical: bytes, signature_b64: str) -> bool:
    try:
        raw_key = base64.b64decode(public_key_b64, validate=True)
        raw_signature = base64.b64decode(signature_b64, validate=True)
        key = Ed25519PublicKey.from_public_bytes(raw_key)
        key.verify(raw_signature, canonical)
    except (binascii.Error, ValueError, InvalidSignature):
        return False
    return True


def _is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdef" for character in value)


def validate_receipt(
    lease: LeaseLike,
    *,
    tenant_id: UUID,
    device_id: UUID,
    user_id: UUID,
    public_key_b64: str,
    slot_index: int,
    client_id: UUID,
    captured_at: datetime,
    ciphertext_sha256: str,
    prev_hash: str,
    signature_b64: str,
    tolerance_seconds: int = SLOT_TOLERANCE_SECONDS,
) -> VerifiedReceipt:
    """Validate lease ownership, slot membership, timing and the device signature."""

    if (
        lease.tenant_id != tenant_id
        or lease.device_id != device_id
        or lease.user_id != user_id
    ):
        raise ApiError(404, "capture_lease_not_found", "Capture lease not found.")
    moment = (
        captured_at.replace(tzinfo=UTC)
        if captured_at.tzinfo is None
        else captured_at.astimezone(UTC)
    )
    scheduled = slot_time(lease, slot_index)
    issued = lease.issued_at.astimezone(UTC)
    expires = lease.expires_at.astimezone(UTC)
    if (
        scheduled is None
        or moment < issued
        or moment > expires
        or abs((moment - scheduled).total_seconds()) > tolerance_seconds
    ):
        raise ApiError(
            422,
            "capture_slot_invalid",
            "This capture does not belong to an expected slot in the lease.",
        )
    if not _is_sha256_hex(ciphertext_sha256) or not _is_sha256_hex(prev_hash):
        raise ApiError(422, "capture_receipt_invalid", "The capture receipt is malformed.")
    payload = receipt_payload(
        tenant_id=tenant_id,
        device_id=device_id,
        user_id=user_id,
        lease_id=lease.id,
        slot_index=slot_index,
        client_id=client_id,
        captured_at=moment,
        ciphertext_sha256=ciphertext_sha256,
        prev_hash=prev_hash,
    )
    canonical = canonical_receipt_bytes(payload)
    if not signature_valid(public_key_b64, canonical, signature_b64):
        raise ApiError(422, "capture_receipt_invalid", "The capture receipt signature is invalid.")
    return VerifiedReceipt(
        canonical=canonical,
        receipt_hash=receipt_digest(canonical),
        captured_at=moment,
    )


def validate_chain_order(lease: LeaseLike, prev_hash: str) -> None:
    if prev_hash != lease.chain_head_hash:
        raise ApiError(
            409,
            "capture_receipt_out_of_order",
            "The capture receipt does not continue this lease's chain.",
        )


def merge_intervals(
    intervals: Iterable[tuple[datetime, datetime]],
) -> list[tuple[datetime, datetime]]:
    ordered = sorted(
        (
            (start.astimezone(UTC), end.astimezone(UTC))
            for start, end in intervals
            if end > start
        ),
        key=lambda interval: interval[0],
    )
    merged: list[tuple[datetime, datetime]] = []
    for start, end in ordered:
        if not merged or start > merged[-1][1]:
            merged.append((start, end))
        else:
            previous_start, previous_end = merged[-1]
            merged[-1] = (previous_start, max(previous_end, end))
    return merged


def heartbeat_active_intervals(
    *,
    session_started_at: datetime,
    session_ended_at: datetime | None,
    heartbeats: Iterable[HeartbeatLike],
) -> list[tuple[datetime, datetime]]:
    """Active coverage implied by accepted server heartbeats.

    Heartbeats from paused/sleeping devices, or with no active seconds, do not create expected
    captures. This is what makes sleep/power-off/lock periods ignored rather than untrusted.
    """

    intervals: list[tuple[datetime, datetime]] = []
    for beat in heartbeats:
        recorded = beat.recorded_at.astimezone(UTC)
        active_seconds = max(0, int(beat.active_seconds or 0))
        state = beat.device_state
        if active_seconds <= 0 or (state and str(state).upper() in PAUSED_DEVICE_STATES):
            continue
        start = max(
            session_started_at.astimezone(UTC),
            recorded - timedelta(seconds=active_seconds),
        )
        end = recorded
        if session_ended_at is not None:
            end = min(end, session_ended_at.astimezone(UTC))
        if end > start:
            intervals.append((start, end))
    return merge_intervals(intervals)


def expected_slot_times(
    lease: LeaseLike, active_intervals: Iterable[tuple[datetime, datetime]]
) -> list[tuple[int, datetime]]:
    """Scheduled slots that fall inside accepted awake, actively tracked intervals."""

    intervals = merge_intervals(active_intervals)
    if not intervals:
        return []
    expected: list[tuple[int, datetime]] = []
    for index, moment in iter_slot_times(lease):
        if any(start <= moment <= end for start, end in intervals):
            expected.append((index, moment))
    return expected


def missing_expected_slots(
    lease: LeaseLike,
    sessions: Iterable[tuple[datetime, datetime | None, Iterable[HeartbeatLike]]],
    covered_slots: Iterable[int],
) -> list[tuple[int, datetime]]:
    """Expected slots with neither a capture receipt nor a deletion intent."""

    intervals: list[tuple[datetime, datetime]] = []
    for started_at, ended_at, heartbeats in sessions:
        intervals.extend(
            heartbeat_active_intervals(
                session_started_at=started_at,
                session_ended_at=ended_at,
                heartbeats=heartbeats,
            )
        )
    covered = {int(index) for index in covered_slots}
    return [
        (index, moment)
        for index, moment in expected_slot_times(lease, intervals)
        if index not in covered
    ]


def deletion_payload(
    *,
    tenant_id: UUID,
    device_id: UUID,
    user_id: UUID,
    lease_id: UUID,
    slot_index: int,
    client_id: UUID,
    slot_time: datetime,
) -> dict[str, object]:
    return {
        "action": "DELETE_CAPTURE",
        "client_id": str(client_id),
        "device_id": str(device_id),
        "lease_id": str(lease_id),
        "slot_index": int(slot_index),
        "slot_time": canonical_captured_at(slot_time),
        "tenant_id": str(tenant_id),
        "user_id": str(user_id),
    }


def canonical_deletion_bytes(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def validate_deletion_intent(
    lease: LeaseLike,
    *,
    tenant_id: UUID,
    device_id: UUID,
    user_id: UUID,
    public_key_b64: str,
    slot_index: int,
    client_id: UUID,
    intended_slot_time: datetime,
    signature_b64: str,
) -> tuple[bytes, datetime, str]:
    """Validate a signed ``DELETE_CAPTURE`` intent for one lease slot."""

    if (
        lease.tenant_id != tenant_id
        or lease.device_id != device_id
        or lease.user_id != user_id
    ):
        raise ApiError(404, "capture_lease_not_found", "Capture lease not found.")
    scheduled = slot_time(lease, slot_index)
    if scheduled is None:
        raise ApiError(422, "capture_slot_invalid", "That capture slot does not exist.")
    moment = (
        intended_slot_time
        if intended_slot_time.tzinfo
        else intended_slot_time.replace(tzinfo=UTC)
    )
    moment = moment.astimezone(UTC)
    if canonical_captured_at(moment) != canonical_captured_at(scheduled):
        raise ApiError(
            422,
            "capture_slot_invalid",
            "The deletion intent does not match the scheduled slot time.",
        )
    payload = deletion_payload(
        tenant_id=tenant_id,
        device_id=device_id,
        user_id=user_id,
        lease_id=lease.id,
        slot_index=slot_index,
        client_id=client_id,
        slot_time=scheduled,
    )
    canonical = canonical_deletion_bytes(payload)
    if not signature_valid(public_key_b64, canonical, signature_b64):
        raise ApiError(
            422,
            "capture_deletion_invalid",
            "The capture deletion intent signature is invalid.",
        )
    return canonical, scheduled, receipt_digest(canonical)
