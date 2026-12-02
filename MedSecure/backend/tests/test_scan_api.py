
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.db import database
from app.main import app
from app.db.registry import register_unit
from app.db.scans import record_scan


TEST_KEYS = {
    "manufacturer": "test-manufacturer-key",
    "distributor": "test-distributor-key",
    "hospital": "test-hospital-key",
    "pharmacy": "test-pharmacy-key",
}


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_scan_api.db"

    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)

    monkeypatch.setattr(
        settings, "manufacturer_api_key", TEST_KEYS["manufacturer"]
    )
    monkeypatch.setattr(
        settings, "distributor_api_key", TEST_KEYS["distributor"]
    )
    monkeypatch.setattr(
        settings, "hospital_api_key", TEST_KEYS["hospital"]
    )
    monkeypatch.setattr(
        settings, "pharmacy_api_key", TEST_KEYS["pharmacy"]
    )

    database.initialize_database()


def auth_headers(role="hospital"):
    return {
        "Authorization": f"Bearer {TEST_KEYS[role]}"
    }


def create_test_data():
    register_unit(
        unit_id="MEDSECURE-SCAN-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-SCAN-001",
        expiry_date="2027-12-31",
    )

    record_scan(
        scan_result="VERIFIED",
        signature_valid=True,
        unit_id="MEDSECURE-SCAN-001",
    )

    record_scan(
        scan_result="INVALID_SIGNATURE",
        signature_valid=False,
        unit_id="MEDSECURE-SCAN-001",
    )


def test_get_scans_success():
    create_test_data()

    with TestClient(app) as client:
        response = client.get(
            "/scans",
            headers=auth_headers(),
        )

    assert response.status_code == 200

    data = response.json()

    assert data["count"] == 2
    assert len(data["scans"]) == 2


def test_get_scans_without_authentication():
    with TestClient(app) as client:
        response = client.get("/scans")

    assert response.status_code == 401


def test_get_scans_with_limit():
    create_test_data()

    with TestClient(app) as client:
        response = client.get(
            "/scans?limit=1",
            headers=auth_headers(),
        )

    assert response.status_code == 200
    assert response.json()["count"] == 1


def test_get_unit_scans_success():
    create_test_data()

    with TestClient(app) as client:
        response = client.get(
            "/units/MEDSECURE-SCAN-001/scans",
            headers=auth_headers(),
        )

    assert response.status_code == 200

    data = response.json()

    assert data["unit_id"] == "MEDSECURE-SCAN-001"
    assert data["count"] == 2


def test_get_unit_scans_without_authentication():
    with TestClient(app) as client:
        response = client.get(
            "/units/MEDSECURE-SCAN-001/scans"
        )

    assert response.status_code == 401


def test_get_unit_scans_does_not_return_other_units():
    register_unit(
        unit_id="MEDSECURE-SCAN-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-SCAN-001",
        expiry_date="2027-12-31",
    )

    register_unit(
        unit_id="MEDSECURE-SCAN-002",
        product_id="MED-PAR-500",
        batch_no="BATCH-SCAN-002",
        expiry_date="2027-12-31",
    )

    record_scan(
        scan_result="VERIFIED",
        signature_valid=True,
        unit_id="MEDSECURE-SCAN-001",
    )

    record_scan(
        scan_result="VERIFIED",
        signature_valid=True,
        unit_id="MEDSECURE-SCAN-002",
    )

    with TestClient(app) as client:
        response = client.get(
            "/units/MEDSECURE-SCAN-001/scans",
            headers=auth_headers(),
        )

    assert response.status_code == 200
    assert response.json()["count"] == 1
