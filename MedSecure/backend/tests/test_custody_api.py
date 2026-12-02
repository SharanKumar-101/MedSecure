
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
    test_db = tmp_path / "test_custody.db"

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


def register_test_unit(client, unit_id="MEDSECURE-CUSTODY-TEST-001"):
    response = client.post(
        "/units",
        json={
            "unit_id": unit_id,
            "product_id": "MED-PAR-500",
            "batch_no": "BATCH-CUSTODY-TEST",
            "expiry_date": "2027-12-31",
        },
    )

    assert response.status_code == 201
    return response


def create_shipment(client, unit_id):
    return client.post(
        f"/units/{unit_id}/custody",
        headers=auth_headers("manufacturer"),
        json={
            "event_type": "SHIPPED",
            "from_custodian_id": "MANUFACTURER-001",
            "to_custodian_id": "HOSPITAL-001",
            "location_id": "MYSURU-WAREHOUSE",
            "idempotency_key": f"SHIP-{unit_id}",
        },
    )


def test_successful_custody_event():
    with TestClient(app) as client:
        unit_id = "MEDSECURE-CUSTODY-SUCCESS"

        register_test_unit(client, unit_id)

        response = create_shipment(client, unit_id)

        assert response.status_code == 201
        assert response.json()["message"] == (
            "Custody event recorded successfully"
        )
        assert response.json()["event"]["event_type"] == "SHIPPED"
        assert response.json()["event"]["actor_role"] == "MANUFACTURER"

        unit_response = client.get(f"/units/{unit_id}")

        assert unit_response.status_code == 200
        assert unit_response.json()["unit"]["status"] == "IN_TRANSIT"
        assert (
            unit_response.json()["unit"]["current_custodian_id"]
            == "MANUFACTURER-001"
        )


def test_wrong_hospital_receipt_rejected():
    with TestClient(app) as client:
        unit_id = "MEDSECURE-CUSTODY-WRONG-HOSPITAL"

        register_test_unit(client, unit_id)

        shipment_response = create_shipment(client, unit_id)
        assert shipment_response.status_code == 201

        receipt_response = client.post(
            f"/units/{unit_id}/custody",
            headers=auth_headers("hospital"),
            json={
                "event_type": "RECEIVED_BY_HOSPITAL",
                "from_custodian_id": "MANUFACTURER-001",
                "to_custodian_id": "HOSPITAL-999",
                "location_id": "WRONG-HOSPITAL",
                "idempotency_key": "WRONG-RECEIPT-001",
            },
        )

        assert receipt_response.status_code == 403
        assert receipt_response.json()["detail"] == (
            "You can only receive medicines for your organization"
        )

        unit_response = client.get(f"/units/{unit_id}")

        assert unit_response.json()["unit"]["status"] == "IN_TRANSIT"
        assert (
            unit_response.json()["unit"]["current_custodian_id"]
            == "MANUFACTURER-001"
        )

        history_response = client.get(
            f"/units/{unit_id}/history",
            headers=auth_headers("hospital"),
        )

        assert history_response.status_code == 200
        assert history_response.json()["total_events"] == 1


def test_unknown_medicine_custody_rejected():
    with TestClient(app) as client:
        response = client.post(
            "/units/UNKNOWN-MEDICINE-001/custody",
            headers=auth_headers("manufacturer"),
            json={
                "event_type": "SHIPPED",
                "from_custodian_id": "MANUFACTURER-001",
                "to_custodian_id": "HOSPITAL-001",
                "idempotency_key": "UNKNOWN-SHIP-001",
            },
        )

        assert response.status_code == 400
        assert response.json()["detail"] == (
            "Medicine unit does not exist"
        )


def test_custody_history_returns_chronological_events():
    with TestClient(app) as client:
        unit_id = "MEDSECURE-CUSTODY-HISTORY"

        register_test_unit(client, unit_id)

        shipment_response = create_shipment(client, unit_id)
        assert shipment_response.status_code == 201

        receipt_response = client.post(
            f"/units/{unit_id}/custody",
            headers=auth_headers("hospital"),
            json={
                "event_type": "RECEIVED_BY_HOSPITAL",
                "from_custodian_id": "MANUFACTURER-001",
                "to_custodian_id": "HOSPITAL-001",
                "location_id": "HOSPITAL-WAREHOUSE",
                "idempotency_key": "HISTORY-RECEIVE-001",
            },
        )

        assert receipt_response.status_code == 201
        assert receipt_response.json()["event"]["actor_role"] == "HOSPITAL"

        history_response = client.get(
            f"/units/{unit_id}/history",
            headers=auth_headers("hospital"),
        )

        assert history_response.status_code == 200

        history = history_response.json()

        assert history["unit_id"] == unit_id
        assert history["total_events"] == 2

        events = history["history"]

        assert events[0]["event_type"] == "SHIPPED"
        assert events[1]["event_type"] == "RECEIVED_BY_HOSPITAL"
        assert events[0]["event_id"] < events[1]["event_id"]


def test_custody_history_unknown_medicine():
    with TestClient(app) as client:
        response = client.get(
            "/units/UNKNOWN-MEDICINE-001/history",
            headers=auth_headers("hospital"),
        )

        assert response.status_code == 404
        assert response.json()["detail"] == (
            "Medicine unit not found"
        )


def test_custody_event_without_api_key_rejected():
    with TestClient(app) as client:
        response = client.post(
            "/units/UNKNOWN-MEDICINE-001/custody",
            json={
                "event_type": "SHIPPED",
                "from_custodian_id": "MANUFACTURER-001",
                "to_custodian_id": "HOSPITAL-001",
            },
        )

        assert response.status_code == 401


def test_custody_event_with_invalid_api_key_rejected():
    with TestClient(app) as client:
        response = client.post(
            "/units/UNKNOWN-MEDICINE-001/custody",
            headers={
                "Authorization": "Bearer invalid-test-key"
            },
            json={
                "event_type": "SHIPPED",
                "from_custodian_id": "MANUFACTURER-001",
                "to_custodian_id": "HOSPITAL-001",
            },
        )

        assert response.status_code == 401


def test_client_cannot_supply_actor_identity():
    with TestClient(app) as client:
        response = client.post(
            "/units/UNKNOWN-MEDICINE-001/custody",
            headers=auth_headers("manufacturer"),
            json={
                "event_type": "SHIPPED",
                "actor_id": "fake-manufacturer",
                "actor_role": "MANUFACTURER",
                "from_custodian_id": "MANUFACTURER-001",
                "to_custodian_id": "HOSPITAL-001",
            },
        )

        assert response.status_code == 422
