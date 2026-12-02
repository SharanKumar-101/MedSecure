from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class CustodyEventRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_type: str = Field(min_length=1, max_length=50)
    from_custodian_id: str | None = Field(default=None, max_length=100)
    to_custodian_id: str | None = Field(default=None, max_length=100)
    location_id: str | None = Field(default=None, max_length=100)
    occurred_at: datetime | None = None
    idempotency_key: str | None = Field(
        default=None,
        min_length=1,
        max_length=200,
    )

class IncidentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_type: str = Field(min_length=1, max_length=100)
    severity: str = Field(min_length=1, max_length=20)
    description: str = Field(min_length=1, max_length=1000)
    unit_id: str | None = Field(default=None, max_length=100)


class IncidentStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(min_length=1, max_length=30)

class RecallCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=5, max_length=1000)

class OfflineScanItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_scan_id: str = Field(min_length=1, max_length=100)
    signed_payload: dict
    device_id: str = Field(min_length=1, max_length=100)
    location_id: str | None = Field(default=None, max_length=100)
    scanned_at: datetime


class OfflineScanSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scans: list[OfflineScanItem] = Field(min_length=1, max_length=100)
