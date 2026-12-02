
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
    test_db = tmp_path / "test_recalls.db"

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


def register_test_units(client):
    for unit_id in ["RECALL-API-001", "RECALL-API-002"]:
        response = client.post(
            "/units",
            json={
                "unit_id": unit_id,
                "product_id": "MED-PAR-500",
                "batch_no": "BATCH-API-RECALL-001",
                "expiry_date": "2028-06-30",
            },
        )

        assert response.status_code == 201


def issue_test_recall(client):
    return client.post(
        "/recalls/batches/BATCH-API-RECALL-001",
        headers=auth_headers("manufacturer"),
        json={
            "reason": "Quality inspection failure"
        },
    )


def test_manufacturer_can_issue_batch_recall():
    with TestClient(app) as client:
        register_test_units(client)

        response = issue_test_recall(client)

        assert response.status_code == 201

        data = response.json()

        assert data["message"] == "Batch recall issued successfully"
        assert data["issued_by"] == "manufacturer-user"
        assert data["recall"]["batch_no"] == "BATCH-API-RECALL-001"
        assert data["recall"]["status"] == "ACTIVE"
        assert data["recall"]["affected_unit_count"] == 2


@pytest.mark.parametrize(
    "role",
    ["distributor", "hospital", "pharmacy"],
)
def test_non_manufacturer_cannot_issue_recall(role):
    with TestClient(app) as client:
        register_test_units(client)

        response = client.post(
            "/recalls/batches/BATCH-API-RECALL-001",
            headers=auth_headers(role),
            json={"reason": "Unauthorized recall attempt"},
        )

        assert response.status_code == 403


def test_recall_requires_authentication():
    with TestClient(app) as client:
        response = client.post(
            "/recalls/batches/BATCH-API-RECALL-001",
            json={"reason": "Unauthorized recall attempt"},
        )

        assert response.status_code == 401


def test_duplicate_batch_recall_returns_conflict():
    with TestClient(app) as client:
        register_test_units(client)

        first_response = issue_test_recall(client)
        second_response = issue_test_recall(client)

        assert first_response.status_code == 201
        assert second_response.status_code == 409


def test_recall_unknown_batch_returns_not_found():
    with TestClient(app) as client:
        response = client.post(
            "/recalls/batches/UNKNOWN-BATCH",
            headers=auth_headers("manufacturer"),
            json={"reason": "Quality inspection failure"},
        )

        assert response.status_code == 404


def test_dashboard_can_list_recalls():
    with TestClient(app) as client:
        register_test_units(client)
        issue_test_recall(client)

        response = client.get(
            "/recalls",
            headers=auth_headers("manufacturer"),
        )

        assert response.status_code == 200

        data = response.json()

        assert data["count"] == 1
        assert len(data["recalls"]) == 1
        assert data["recalls"][0]["batch_no"] == "BATCH-API-RECALL-001"
        assert data["recalls"][0]["affected_unit_count"] == 2


def test_dashboard_requires_authentication():
    with TestClient(app) as client:
        response = client.get("/recalls")

        assert response.status_code == 401


def test_recall_reason_is_required():
    with TestClient(app) as client:
        register_test_units(client)

        response = client.post(
            "/recalls/batches/BATCH-API-RECALL-001",
            headers=auth_headers("manufacturer"),
            json={"reason": ""},
        )

        assert response.status_code == 422
