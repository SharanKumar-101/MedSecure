from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.medicine_signing import create_signed_medicine_payload
from app.core.payload import MedicinePayload
from app.db import database
from app.db.registry import register_unit
from app.db.scans import list_scans
from app.main import app


TEST_KEY = "test-hospital-key"


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "offline.db")
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)
    monkeypatch.setattr(settings, "manufacturer_api_key", "test-manufacturer-key")
    monkeypatch.setattr(settings, "distributor_api_key", "test-distributor-key")
    monkeypatch.setattr(settings, "hospital_api_key", TEST_KEY)
    monkeypatch.setattr(settings, "pharmacy_api_key", "test-pharmacy-key")
    database.initialize_database()

    register_unit(
        unit_id="MEDSECURE-OFFLINE-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-OFFLINE-001",
        expiry_date="2028-06-30",
    )


def signed_payload():
    medicine = MedicinePayload(
        issuer_key_id="medsecure-dev-1",
        unit_id="MEDSECURE-OFFLINE-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-OFFLINE-001",
        expiry="2028-06-30",
    )
    return create_signed_medicine_payload(medicine)


def headers():
    return {"Authorization": f"Bearer {TEST_KEY}"}


def make_request(payload, scan_id="OFFLINE-001"):
    return {
        "scans": [{
            "client_scan_id": scan_id,
            "signed_payload": payload,
            "device_id": "DEVICE-001",
            "location_id": "PHARMACY-001",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        }]
    }


def test_offline_scan_sync_success():
    payload = signed_payload()

    with TestClient(app) as client:
        response = client.post(
            "/scans/sync",
            json=make_request(payload),
            headers=headers(),
        )

    assert response.status_code == 200
    data = response.json()
    assert data["synced"] == 1
    assert data["results"][0]["verification"]["result"] == "VERIFIED"

    scans = list_scans()
    assert len(scans) == 1
    assert scans[0]["online_status"] == "OFFLINE_SYNCED"
    assert scans[0]["client_scan_id"] == "OFFLINE-001"
    assert scans[0]["signed_payload"]


def test_repeated_offline_sync_does_not_duplicate_scan():
    payload = signed_payload()
    request_data = make_request(payload, "OFFLINE-DUPLICATE-001")

    with TestClient(app) as client:
        first = client.post(
            "/scans/sync", json=request_data, headers=headers()
        )
        second = client.post(
            "/scans/sync", json=request_data, headers=headers()
        )

    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["results"][0]["scan_id"] == (
        second.json()["results"][0]["scan_id"]
    )
    assert len(list_scans()) == 1


def test_reusing_scan_id_with_different_payload_is_rejected():
    payload = signed_payload()
    request_data = make_request(payload, "OFFLINE-REUSE-001")

    with TestClient(app) as client:
        first = client.post(
            "/scans/sync", json=request_data, headers=headers()
        )

        changed_payload = dict(payload)
        changed_payload["unit_id"] = "DIFFERENT-UNIT"

        second = client.post(
            "/scans/sync",
            json=make_request(changed_payload, "OFFLINE-REUSE-001"),
            headers=headers(),
        )

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.json()["rejected"] == 1
    assert len(list_scans()) == 1


def test_offline_sync_requires_authentication():
    with TestClient(app) as client:
        response = client.post(
            "/scans/sync",
            json=make_request(signed_payload()),
        )

    assert response.status_code == 401
