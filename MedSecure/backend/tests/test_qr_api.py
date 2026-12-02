import io

import pytest
from fastapi.testclient import TestClient
from app.db.incidents import list_incidents
from app.db import database
from app.main import app
from app.core.medicine_signing import create_signed_medicine_payload
from app.core.payload import MedicinePayload
from app.core.qr_generator import create_qr_image
from app.db.registry import register_unit
from app.db.recalls import recall_batch
from app.db.scans import list_scans


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_medsecure.db"

    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)

    database.initialize_database()


def generate_test_qr(unit_id="MEDSECURE-TEST-001"):
    medicine = MedicinePayload(
        issuer_key_id="medsecure-dev-1",
        unit_id=unit_id,
        product_id="MED-PAR-500",
        batch_no="BATCH-TEST-001",
        expiry="2027-12-31",
    )

    signed_payload = create_signed_medicine_payload(medicine)
    qr_image = create_qr_image(signed_payload)

    image_buffer = io.BytesIO()
    qr_image.save(image_buffer, format="PNG")

    return image_buffer.getvalue()


def register_test_unit():
    register_unit(
        unit_id="MEDSECURE-TEST-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-TEST-001",
        expiry_date="2027-12-31",
    )


def test_valid_registered_qr():
    register_test_unit()
    qr_bytes = generate_test_qr()

    with TestClient(app) as client:
        response = client.post(
            "/verify/qr",
            files={"file": ("medicine.png", qr_bytes, "image/png")},
        )

    assert response.status_code == 200
    assert response.json()["result"] == "VERIFIED"
    assert response.json()["signature_valid"] is True
    assert response.json()["registry_match"] is True


def test_invalid_image():
    with TestClient(app) as client:
        response = client.post(
            "/verify/qr",
            files={"file": ("invalid.png", b"not an image", "image/png")},
        )

    assert response.status_code == 400


def test_non_image_upload():
    with TestClient(app) as client:
        response = client.post(
            "/verify/qr",
            files={"file": ("document.txt", b"hello", "text/plain")},
        )

    assert response.status_code == 400


def test_invalid_signature():
    qr_bytes = generate_test_qr()

    from app.core.qr_decoder import decode_qr_image

    signed_payload = decode_qr_image(qr_bytes)
    signed_payload["signature"] = "invalid-signature"

    qr_image = create_qr_image(signed_payload)
    image_buffer = io.BytesIO()
    qr_image.save(image_buffer, format="PNG")

    with TestClient(app) as client:
        response = client.post(
            "/verify/qr",
            files={
                "file": (
                    "tampered.png",
                    image_buffer.getvalue(),
                    "image/png",
                )
            },
        )

    assert response.status_code == 200
    assert response.json()["result"] == "INVALID_SIGNATURE"
    assert response.json()["signature_valid"] is False


def test_unregistered_medicine():
    qr_bytes = generate_test_qr("MEDSECURE-UNKNOWN-999")

    with TestClient(app) as client:
        response = client.post(
            "/verify/qr",
            files={"file": ("unknown.png", qr_bytes, "image/png")},
        )
    print("STATUS:", response.status_code)
    print("RESPONSE:", response.json())
    assert response.status_code == 200
    assert response.json()["result"] == "NOT_REGISTERED"
    assert response.json()["signature_valid"] is True
    assert response.json()["registry_match"] is False

def test_invalid_signature_automatically_creates_incident():
    from app.core.qr_decoder import decode_qr_image

    # Generate a QR and deliberately corrupt its signature.
    qr_bytes = generate_test_qr()

    signed_payload = decode_qr_image(qr_bytes)
    signed_payload["signature"] = "invalid-signature"

    qr_image = create_qr_image(signed_payload)
    image_buffer = io.BytesIO()
    qr_image.save(image_buffer, format="PNG")

    with TestClient(app) as client:
        response = client.post(
            "/verify/qr",
            files={
                "file": (
                    "suspicious_medicine.png",
                    image_buffer.getvalue(),
                    "image/png",
                )
            },
        )

    assert response.status_code == 200
    assert response.json()["result"] == "INVALID_SIGNATURE"

    incidents = list_incidents()

    assert len(incidents) == 1
    assert incidents[0]["incident_type"] == "SUSPICIOUS_QR_SCAN"
    assert incidents[0]["severity"] == "HIGH"
    assert incidents[0]["status"] == "OPEN"
    scans = list_scans()

    assert len(scans) == 1
    assert scans[0]["scan_result"] == "INVALID_SIGNATURE"
    assert scans[0]["signature_valid"] == 0
    assert scans[0]["online_status"] == "ONLINE"
    assert scans[0]["unit_id"] is None

def test_recalled_batch_qr_creates_critical_incident():
    # Register the medicine unit.
    register_test_unit()

    # Issue an active recall for its batch.
    recall_batch(
        batch_no="BATCH-TEST-001",
        reason="Quality testing failure detected.",
        issued_by="manufacturer-user",
        issued_by_role="MANUFACTURER",
    )

    # Generate a genuine Ed25519-signed QR.
    qr_bytes = generate_test_qr()

    # Submit the QR for verification.
    with TestClient(app) as client:
        response = client.post(
            "/verify/qr",
            files={"file": ("recalled_medicine.png", qr_bytes, "image/png")},
        )

    assert response.status_code == 200

    result = response.json()

    # Verify signature and registry independently.
    assert result["signature_valid"] is True
    assert result["registry_match"] is True

    # The active recall must override normal VERIFIED status.
    assert result["result"] == "BATCH_RECALLED"
    assert result["unit_id"] == "MEDSECURE-TEST-001"
    assert result["batch_no"] == "BATCH-TEST-001"

    # Verify automatic CRITICAL incident creation.
    incidents = list_incidents()

    assert len(incidents) == 1
    assert incidents[0]["severity"] == "CRITICAL"
    assert incidents[0]["unit_id"] == "MEDSECURE-TEST-001"

    # Verify scan logging.
    scans = list_scans()

    assert len(scans) == 1
    assert scans[0]["scan_result"] == "BATCH_RECALLED"
    assert scans[0]["signature_valid"] == 1
