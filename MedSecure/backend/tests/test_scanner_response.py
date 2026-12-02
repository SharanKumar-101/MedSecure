import pytest

import app.db.database as database
from app.db.registry import register_unit, record_custody_event
from app.core.scanner_response import build_scanner_response


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "scanner.db")
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)
    database.initialize_database()

    register_unit(
        unit_id="SCANNER-TEST-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-SCANNER-001",
        expiry_date="2028-06-30",
    )


def verified_result():
    return {
        "result": "VERIFIED",
        "signature_valid": True,
        "registry_match": True,
        "unit_id": "SCANNER-TEST-001",
        "product_id": "MED-PAR-500",
        "batch_no": "BATCH-SCANNER-001",
        "expiry_date": "2028-06-30",
        "message": "Digital signature and registry details verified",
    }


def ship_to_distributor():
    return record_custody_event(
        unit_id="SCANNER-TEST-001",
        event_type="SHIPPED",
        actor_id="EMP-MANUFACTURER",
        actor_role="MANUFACTURER",
        from_custodian_id="MANUFACTURER-001",
        to_custodian_id="DISTRIBUTOR-001",
    )


def test_no_custody_events_returns_pending():
    response = build_scanner_response(verified_result())

    assert response["status"] == "PENDING_CUSTODY"
    assert response["timeline"] == []
    assert response["attack_type"] is None


def test_shipment_without_receipt_returns_pending():
    ship_to_distributor()

    response = build_scanner_response(verified_result())

    assert response["status"] == "PENDING_CUSTODY"
    assert response["timeline"][0]["stage"].startswith("Shipped")
    assert response["timeline"][0]["completed"] is False


def test_complete_custody_handoff_returns_verified():
    ship_to_distributor()

    record_custody_event(
        unit_id="SCANNER-TEST-001",
        event_type="RECEIVED_BY_DISTRIBUTOR",
        actor_id="EMP-DISTRIBUTOR",
        actor_role="DISTRIBUTOR",
        from_custodian_id="MANUFACTURER-001",
        to_custodian_id="DISTRIBUTOR-001",
    )

    response = build_scanner_response(verified_result())

    assert response["status"] == "VERIFIED"
    assert response["title"] == "Authentic Unit - Custody Logged"
    assert len(response["timeline"]) == 2
    assert all(event["completed"] for event in response["timeline"])


def test_inconsistent_custody_history_returns_mismatch():
    ship_to_distributor()

    record_custody_event(
        unit_id="SCANNER-TEST-001",
        event_type="RECEIVED_BY_DISTRIBUTOR",
        actor_id="EMP-DISTRIBUTOR",
        actor_role="DISTRIBUTOR",
        from_custodian_id="MANUFACTURER-001",
        to_custodian_id="DISTRIBUTOR-001",
    )

    # Simulate corrupted historical custody data.
    with database.get_connection() as connection:
        connection.execute(
            """
            UPDATE custody_events
            SET from_custodian_id = ?
            WHERE unit_id = ?
              AND event_type = 'RECEIVED_BY_DISTRIBUTOR'
            """,
            ("WRONG-CUSTODIAN", "SCANNER-TEST-001"),
        )

    response = build_scanner_response(verified_result())

    assert response["status"] == "CUSTODY_MISMATCH"
    assert response["attack_type"] == "CUSTODY_MISMATCH"


def test_recalled_batch_returns_recalled_status():
    verification = verified_result()
    verification["result"] = "BATCH_RECALLED"
    verification["message"] = "This batch has been recalled."

    response = build_scanner_response(verification)

    assert response["status"] == "RECALLED"
    assert response["attack_type"] == "BATCH_RECALLED"


def test_invalid_signature_does_not_claim_custody_verified():
    verification = verified_result()
    verification["result"] = "INVALID_SIGNATURE"
    verification["signature_valid"] = False

    response = build_scanner_response(verification)

    assert response["status"] == "SUSPICIOUS"
    assert response["timeline"] == []
