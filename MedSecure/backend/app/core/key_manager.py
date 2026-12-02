
import base64

from nacl.signing import SigningKey, VerifyKey

from app.core.config import settings


def get_signing_key() -> SigningKey:
    """Load the Ed25519 private signing key."""
    encoded_key = settings.signing_private_key

    if not encoded_key:
        raise RuntimeError(
            "MEDSECURE_SIGNING_PRIVATE_KEY is not configured"
        )

    raw_key = base64.b64decode(encoded_key, validate=True)

    return SigningKey(raw_key)


def get_verify_key() -> VerifyKey:
    """Derive the public verification key."""
    return get_signing_key().verify_key


def get_public_key_base64() -> str:
    """Return the public key in Base64 format."""
    public_key = get_verify_key()

    return base64.b64encode(
        bytes(public_key)
    ).decode("ascii")
