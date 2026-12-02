
from app.core.crypto import sign_payload, verify_payload
from app.core.key_manager import get_signing_key, get_verify_key
from app.core.payload import MedicinePayload


def create_signed_medicine_payload(
    medicine: MedicinePayload,
) -> dict:
    """Create and digitally sign a medicine payload."""

    payload = medicine.to_signing_dict()
    signing_key = get_signing_key()

    return sign_payload(payload, signing_key)


def verify_medicine_payload(signed_payload: dict) -> bool:
    """Verify the digital signature of a medicine payload."""

    verify_key = get_verify_key()

    return verify_payload(signed_payload, verify_key)
