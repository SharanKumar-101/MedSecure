
from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class MedicinePayload(BaseModel):
    """Standard payload identifying one serialized medicine unit."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1

    issuer_key_id: str = Field(min_length=1, max_length=64)
    unit_id: str = Field(min_length=1, max_length=100)
    product_id: str = Field(min_length=1, max_length=100)
    batch_no: str = Field(min_length=1, max_length=100)
    expiry: date

    def to_signing_dict(self) -> dict:
        """Return a JSON-compatible dictionary for digital signing."""
        return self.model_dump(mode="json")
