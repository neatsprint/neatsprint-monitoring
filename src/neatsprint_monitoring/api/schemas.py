from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class DeviceRegister(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    platform: str = Field(pattern="^(WINDOWS|MACOS|LINUX)$")
    public_key: str = Field(min_length=32, max_length=4096)
    agent_version: str | None = Field(default=None, max_length=32)


class SessionStart(BaseModel):
    work_session_id: UUID
    device_id: UUID | None = None
    agent_version: str | None = Field(default=None, max_length=32)
    platform: str | None = Field(default=None, max_length=32)


class Heartbeat(BaseModel):
    active_seconds: int = Field(default=0, ge=0, le=3600)
    idle_seconds: int = Field(default=0, ge=0, le=3600)
    device_state: str | None = Field(default=None, max_length=32)
    agent_version: str | None = Field(default=None, max_length=32)
    platform: str | None = Field(default=None, max_length=32)


class DeviceCommandRequest(BaseModel):
    type: str = Field(pattern="^(SUSPEND|RESUME|REVOKE|WIPE)$")


class DeviceTrustUpdate(BaseModel):
    """Administrator approval or revocation of the MANAGED trust tier (ADR-049)."""

    trust_level: Literal["STANDARD", "MANAGED"]
    reason: str | None = Field(default=None, max_length=240)


class CaptureDeletionIntentIn(BaseModel):
    lease_id: UUID
    slot_index: int = Field(ge=0)
    client_id: UUID
    slot_time: datetime
    signature: str = Field(min_length=32, max_length=256)
