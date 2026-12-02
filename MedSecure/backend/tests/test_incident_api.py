
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.db import database
from app.main import app


TEST_KEYS = {
    "manufacturer": "test-manufacturer-key",
    "distributor": "test-distributor-key",
    "hospital": "test-hospital-key",
    "pharmacy": "test-pharmacy-key",
}


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_incidents.db"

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


def auth_headers(role):
    return {
        "Authorization": f"Bearer {TEST_KEYS[role]}"
    }


def register_test_unit(client):
    response = client.post(
        "/units",
        json={
            "unit_id": "MEDSECURE-INCIDENT-001",
            "product_id": "MED-PAR-500",
            "batch_no": "BATCH-INCIDENT-001",
            "expiry_date": "2027-12-31",
        },
    )

    assert response.status_code == 201


def report_test_incident(client):
    return client.post(
        "/incidents",
        headers=auth_headers("hospital"),
        json={
            "incident_type": "SUSPICIOUS_QR",
            "severity": "HIGH",
            "description": "QR code verification failed",
            "unit_id": "MEDSECURE-INCIDENT-001",
        },
    )


def test_report_incident_success():
    with TestClient(app) as client:
        register_test_unit(client)

        response = report_test_incident(client)

        assert response.status_code == 201

        data = response.json()

        assert data["message"] == "Incident reported successfully"
        assert data["reported_by"] == "hospital-user"
        assert data["incident"]["incident_type"] == "SUSPICIOUS_QR"
        assert data["incident"]["severity"] == "HIGH"
        assert data["incident"]["status"] == "OPEN"


def test_report_incident_without_authentication():
    with TestClient(app) as client:
        response = client.post(
            "/incidents",
            json={
                "incident_type": "SUSPICIOUS_QR",
                "severity": "HIGH",
                "description": "Suspicious QR detected",
            },
        )

        assert response.status_code == 401


def test_report_incident_with_unknown_unit():
    with TestClient(app) as client:
        response = client.post(
            "/incidents",
            headers=auth_headers("hospital"),
            json={
                "incident_type": "SUSPICIOUS_QR",
                "severity": "HIGH",
                "description": "Unknown medicine detected",
                "unit_id": "UNKNOWN-MEDICINE",
            },
        )

        assert response.status_code == 400


def test_list_incidents():
    with TestClient(app) as client:
        register_test_unit(client)
        report_test_incident(client)

        response = client.get(
            "/incidents",
            headers=auth_headers("manufacturer"),
        )

        assert response.status_code == 200
        assert response.json()["count"] == 1
        assert len(response.json()["incidents"]) == 1


def test_get_single_incident():
    with TestClient(app) as client:
        register_test_unit(client)
        create_response = report_test_incident(client)

        incident_id = create_response.json()["incident"]["incident_id"]

        response = client.get(
            f"/incidents/{incident_id}",
            headers=auth_headers("manufacturer"),
        )

        assert response.status_code == 200
        assert response.json()["incident_id"] == incident_id


def test_get_unknown_incident():
    with TestClient(app) as client:
        response = client.get(
            "/incidents/999",
            headers=auth_headers("manufacturer"),
        )

        assert response.status_code == 404


def test_filter_incidents_by_status():
    with TestClient(app) as client:
        register_test_unit(client)
        report_test_incident(client)

        response = client.get(
            "/incidents?status=OPEN",
            headers=auth_headers("manufacturer"),
        )

        assert response.status_code == 200
        assert response.json()["count"] == 1

        response = client.get(
            "/incidents?status=RESOLVED",
            headers=auth_headers("manufacturer"),
        )

        assert response.status_code == 200
        assert response.json()["count"] == 0


def test_update_incident_status():
    with TestClient(app) as client:
        register_test_unit(client)
        create_response = report_test_incident(client)

        incident_id = create_response.json()["incident"]["incident_id"]

        response = client.patch(
            f"/incidents/{incident_id}/status",
            headers=auth_headers("manufacturer"),
            json={"status": "INVESTIGATING"},
        )

        assert response.status_code == 200
        assert response.json()["incident"]["status"] == "INVESTIGATING"


def test_resolve_incident():
    with TestClient(app) as client:
        register_test_unit(client)
        create_response = report_test_incident(client)

        incident_id = create_response.json()["incident"]["incident_id"]

        response = client.patch(
            f"/incidents/{incident_id}/status",
            headers=auth_headers("manufacturer"),
            json={"status": "RESOLVED"},
        )

        assert response.status_code == 200
        assert response.json()["incident"]["status"] == "RESOLVED"
        assert response.json()["incident"]["resolved_at"] is not None


def test_invalid_incident_status():
    with TestClient(app) as client:
        register_test_unit(client)
        create_response = report_test_incident(client)

        incident_id = create_response.json()["incident"]["incident_id"]

        response = client.patch(
            f"/incidents/{incident_id}/status",
            headers=auth_headers("manufacturer"),
            json={"status": "INVALID"},
        )

        assert response.status_code == 400
