
import secrets

from fastapi import HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import settings


security = HTTPBearer(auto_error=False)


# Maps configured API keys to trusted participant identities.
def get_api_key_registry():
    return {
        settings.manufacturer_api_key: {
            "actor_id": "manufacturer-user",
            "actor_role": "MANUFACTURER",
            "custodian_id": "MANUFACTURER-001",
        },
        settings.distributor_api_key: {
            "actor_id": "distributor-user",
            "actor_role": "DISTRIBUTOR",
            "custodian_id": "DISTRIBUTOR-001",
        },
        settings.hospital_api_key: {
            "actor_id": "hospital-user",
            "actor_role": "HOSPITAL",
            "custodian_id": "HOSPITAL-001",
        },
        settings.pharmacy_api_key: {
            "actor_id": "pharmacy-user",
            "actor_role": "PHARMACY",
            "custodian_id": "PHARMACY-001",
        },
    }


def get_current_actor(
    credentials: HTTPAuthorizationCredentials | None = Security(security),
):
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    supplied_key = credentials.credentials

    registry = get_api_key_registry()

    if not supplied_key or not any(
        secrets.compare_digest(supplied_key, configured_key)
        for configured_key in registry
        if configured_key
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    for configured_key, actor in registry.items():
        if configured_key and secrets.compare_digest(
            supplied_key, configured_key
        ):
            return actor

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid API key",
        headers={"WWW-Authenticate": "Bearer"},
    )
