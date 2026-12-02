
import base64
import binascii
import json
from typing import Any, Mapping

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey


def generate_keypair() -> tuple[SigningKey, VerifyKey]:
    """
    Generate an Ed25519 private/public keypair.

    Keep the SigningKey private.
    The VerifyKey can be shared with verification systems.
    """
    signing_key = SigningKey.generate()
    verify_key = signing_key.verify_key
    return signing_key, verify_key


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """
    Convert a payload into a deterministic JSON byte representation.

    Sorting keys and fixing separators ensures that the same data
    produces the same bytes before signing and verification.
    """
    if not isinstance(payload, Mapping):
        raise TypeError("Payload must be a mapping")

    return json.dumps(
        dict(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_payload(
    payload: Mapping[str, Any],
    signing_key: SigningKey,
) -> dict[str, Any]:
    """
    Sign an unsigned unit payload and return a copy containing
    its Base64-encoded Ed25519 signature.
    """
    if "signature" in payload:
        raise ValueError("Payload must not already contain a signature")

    message = canonical_json_bytes(payload)
    signed_message = signing_key.sign(message)

    result = dict(payload)
    result["signature"] = base64.b64encode(
        signed_message.signature
    ).decode("ascii")

    return result


def verify_payload(
    signed_payload: Mapping[str, Any],
    verify_key: VerifyKey,
) -> bool:
    """
    Verify a signed payload.

    Returns True only if the signature is valid for the payload.
    Returns False for missing, malformed or invalid signatures.
    """
    if not isinstance(signed_payload, Mapping):
        return False

    signature_text = signed_payload.get("signature")

    if not isinstance(signature_text, str):
        return False

    unsigned_payload = dict(signed_payload)
    unsigned_payload.pop("signature", None)

    try:
        signature = base64.b64decode(
            signature_text,
            validate=True,
        )

        message = canonical_json_bytes(unsigned_payload)

        verify_key.verify(message, signature)
        return True

    except (
        BadSignatureError,
        ValueError,
        TypeError,
        binascii.Error,
    ):
        return False
