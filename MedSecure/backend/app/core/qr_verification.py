
from pydantic import ValidationError

from app.core.medicine_signing import verify_medicine_payload
from app.core.payload import MedicinePayload
from app.db.database import get_connection


EXPECTED_ISSUER_KEY_ID = "medsecure-dev-1"


def verify_qr_payload(signed_payload: dict) -> dict:
    """Verify QR signature, payload structure, registry and batch recall."""

    # 1. Verify the digital signature.
    if not verify_medicine_payload(signed_payload):
        return {
            "result": "INVALID_SIGNATURE",
            "signature_valid": False,
            "registry_match": False,
            "message": "Digital signature verification failed",
        }

    # 2. Remove signature before validating medicine fields.
    unsigned_payload = {
        key: value
        for key, value in signed_payload.items()
        if key != "signature"
    }

    try:
        medicine = MedicinePayload.model_validate(unsigned_payload)
    except ValidationError:
        return {
            "result": "INVALID_PAYLOAD",
            "signature_valid": True,
            "registry_match": False,
            "message": "Medicine payload structure is invalid",
        }

    # 3. Check the trusted issuer key ID.
    if medicine.issuer_key_id != EXPECTED_ISSUER_KEY_ID:
        return {
            "result": "UNTRUSTED_ISSUER",
            "signature_valid": True,
            "registry_match": False,
            "message": "Issuer key ID is not recognized",
        }

    # 4. Look up the medicine in the registry.
    with get_connection() as connection:
        unit = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            (medicine.unit_id,),
        ).fetchone()

    if unit is None:
        return {
            "result": "NOT_REGISTERED",
            "signature_valid": True,
            "registry_match": False,
            "message": "Medicine unit does not exist in the registry",
        }

    unit = dict(unit)

    # 5. Compare signed information with registered information.
    registry_match = (
        medicine.product_id == unit["product_id"]
        and medicine.batch_no == unit["batch_no"]
        and medicine.expiry.isoformat() == unit["expiry_date"]
    )

    if not registry_match:
        return {
            "result": "REGISTRY_MISMATCH",
            "signature_valid": True,
            "registry_match": False,
            "unit_id": unit["unit_id"],
            "product_id": unit["product_id"],
            "batch_no": unit["batch_no"],
            "expiry_date": unit["expiry_date"],
            "message": "QR details do not match registry records",
        }

    # 6. Check whether the registered batch has an active recall.
    with get_connection() as connection:
        recall = connection.execute(
            """
            SELECT recall_id, reason, issued_by, created_at
            FROM recalls
            WHERE batch_no = ?
              AND status = 'ACTIVE'
            ORDER BY recall_id DESC
            LIMIT 1
            """,
            (unit["batch_no"],),
        ).fetchone()

    if recall is not None:
        recall = dict(recall)

        return {
            "result": "BATCH_RECALLED",
            "signature_valid": True,
            "registry_match": True,
            "unit_id": unit["unit_id"],
            "product_id": unit["product_id"],
            "batch_no": unit["batch_no"],
            "expiry_date": unit["expiry_date"],
            "unit_status": unit["status"],
            "recall_id": recall["recall_id"],
            "recall_reason": recall["reason"],
            "message": "This medicine belongs to an actively recalled batch. Do not dispense.",
        }

    # 7. No active recall: verification succeeds.
    return {
        "result": "VERIFIED",
        "signature_valid": True,
        "registry_match": True,
        "unit_id": unit["unit_id"],
        "product_id": unit["product_id"],
        "batch_no": unit["batch_no"],
        "expiry_date": unit["expiry_date"],
        "unit_status": unit["status"],
        "message": "Digital signature and registry details verified",
    }
