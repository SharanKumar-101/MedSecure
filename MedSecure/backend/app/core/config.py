
import base64
import binascii

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application configuration loaded from environment variables.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "MedSecure API"

    # Base64-encoded Ed25519 private signing key.
    signing_private_key: str = Field(
        default="",
        validation_alias="MEDSECURE_SIGNING_PRIVATE_KEY",
    )

    # API keys for authorized MedSecure participants.
    manufacturer_api_key: str = Field(
        default="",
        validation_alias="MEDSECURE_MANUFACTURER_API_KEY",
    )

    distributor_api_key: str = Field(
        default="",
        validation_alias="MEDSECURE_DISTRIBUTOR_API_KEY",
    )

    hospital_api_key: str = Field(
        default="",
        validation_alias="MEDSECURE_HOSPITAL_API_KEY",
    )

    pharmacy_api_key: str = Field(
        default="",
        validation_alias="MEDSECURE_PHARMACY_API_KEY",
    )

    @field_validator("signing_private_key")
    @classmethod
    def validate_signing_private_key(cls, value: str) -> str:
        if not value:
            return value

        try:
            decoded = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            raise ValueError(
                "Signing private key must be valid Base64"
            )

        if len(decoded) != 32:
            raise ValueError(
                "Ed25519 private signing key must decode to 32 bytes"
            )

        return value


settings = Settings()
