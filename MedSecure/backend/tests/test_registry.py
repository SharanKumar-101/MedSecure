
import sqlite3

import pytest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import app.db.database as database
from app.db.registry import register_unit, record_custody_event


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    # Give every test its own temporary SQLite database.
    test_db = tmp_path / "test_medsecure.db"

    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)

    database.initialize_database()


def test_register_unit_success():
    result = register_unit(
        "TEST-UNIT-001",
        "TEST-PRODUCT",
        "BATCH-001",
        "2028-12-31",
    )

    assert result["unit_id"] == "TEST-UNIT-001"
    assert result["product_id"] == "TEST-PRODUCT"
    assert result["status"] == "MANUFACTURED"


def test_duplicate_unit_id_rejected():
    register_unit(
        "TEST-UNIT-002",
        "TEST-PRODUCT",
        "BATCH-001",
        "2028-12-31",
    )

    with pytest.raises(sqlite3.IntegrityError):
        register_unit(
            "TEST-UNIT-002",
            "TEST-PRODUCT",
            "BATCH-001",
            "2028-12-31",
        )


def test_empty_unit_id_rejected():
    with pytest.raises(ValueError):
        register_unit(
            "",
            "TEST-PRODUCT",
            "BATCH-001",
            "2028-12-31",
        )


def test_invalid_expiry_date_rejected():
    with pytest.raises(ValueError):
        register_unit(
            "TEST-UNIT-004",
            "TEST-PRODUCT",
            "BATCH-001",
            "31-12-2028",
        )

def test_record_custody_event_success():
    register_unit(
        "TEST-CUSTODY-001",
        "TEST-PRODUCT",
        "BATCH-001",
        "2028-12-31",
    )

    event = record_custody_event(
        unit_id="TEST-CUSTODY-001",
        event_type="SHIPPED",
        actor_id="MANUFACTURER-001",
        actor_role="MANUFACTURER",
        from_custodian_id="MANUFACTURER-001",
        to_custodian_id="DISTRIBUTOR-001",
        location_id="FACTORY-001",
    )

    assert event["unit_id"] == "TEST-CUSTODY-001"
    assert event["event_type"] == "SHIPPED"
    assert event["from_custodian_id"] == "MANUFACTURER-001"
    assert event["to_custodian_id"] == "DISTRIBUTOR-001"


def test_custody_event_for_unknown_unit_rejected():
    with pytest.raises(ValueError, match="does not exist"):
        record_custody_event(
            unit_id="UNKNOWN-UNIT",
            event_type="SHIPPED",
            actor_id="MANUFACTURER-001",
            actor_role="MANUFACTURER",
        )



def test_duplicate_idempotency_key_rejected():
    register_unit(
        "TEST-CUSTODY-002",
        "TEST-PRODUCT",
        "BATCH-001",
        "2028-12-31",
    )

    record_custody_event(
        unit_id="TEST-CUSTODY-002",
        event_type="SHIPPED",
        actor_id="MANUFACTURER-001",
        actor_role="MANUFACTURER",
        from_custodian_id="MANUFACTURER-001",
        to_custodian_id="DISTRIBUTOR-001",
        idempotency_key="SHIP-REQUEST-001",
    )

    with pytest.raises(sqlite3.IntegrityError):
        record_custody_event(
            unit_id="TEST-CUSTODY-002",
            event_type="SHIPPED",
            actor_id="MANUFACTURER-001",
            actor_role="MANUFACTURER",
            from_custodian_id="MANUFACTURER-001",
            to_custodian_id="DISTRIBUTOR-001",
            idempotency_key="SHIP-REQUEST-001",
        )

def test_complete_medicine_lifecycle():
    register_unit(
        "TEST-LIFECYCLE-001",
        "TEST-PRODUCT",
        "BATCH-001",
        "2028-12-31",
    )

    # 1. Manufacturer dispatches medicine.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="SHIPPED",
        actor_id="EMP-MANUFACTURER",
        actor_role="MANUFACTURER",
        from_custodian_id="MANUFACTURER-001",
        to_custodian_id="DISTRIBUTOR-001",
    )

    # Medicine is in transit. Manufacturer remains custodian.
    with database.get_connection() as connection:
        unit = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            ("TEST-LIFECYCLE-001",),
        ).fetchone()

    assert unit["status"] == "IN_TRANSIT"
    assert unit["current_custodian_id"] == "MANUFACTURER-001"

    # 2. Distributor confirms receipt.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="RECEIVED_BY_DISTRIBUTOR",
        actor_id="EMP-DISTRIBUTOR",
        actor_role="DISTRIBUTOR",
        from_custodian_id="MANUFACTURER-001",
        to_custodian_id="DISTRIBUTOR-001",
    )

    # 3. Distributor dispatches to hospital.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="SHIPPED",
        actor_id="EMP-DISTRIBUTOR",
        actor_role="DISTRIBUTOR",
        from_custodian_id="DISTRIBUTOR-001",
        to_custodian_id="HOSPITAL-001",
    )

    # 4. Hospital confirms receipt.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="RECEIVED_BY_HOSPITAL",
        actor_id="EMP-HOSPITAL",
        actor_role="HOSPITAL",
        from_custodian_id="DISTRIBUTOR-001",
        to_custodian_id="HOSPITAL-001",
    )

    # 5. Hospital dispatches to pharmacy.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="SHIPPED",
        actor_id="EMP-HOSPITAL",
        actor_role="HOSPITAL",
        from_custodian_id="HOSPITAL-001",
        to_custodian_id="PHARMACY-001",
    )

    # 6. Pharmacy confirms receipt.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="RECEIVED_BY_PHARMACY",
        actor_id="EMP-PHARMACY",
        actor_role="PHARMACY",
        from_custodian_id="HOSPITAL-001",
        to_custodian_id="PHARMACY-001",
    )

    # 7. Pharmacy dispenses the medicine.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="DISPENSED",
        actor_id="EMP-PHARMACY",
        actor_role="PHARMACY",
        from_custodian_id="PHARMACY-001",
    )

    # 8. Medicine is administered.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="ADMINISTERED",
        actor_id="EMP-PHARMACY",
        actor_role="PHARMACY",
        from_custodian_id="PHARMACY-001",
    )

    # 9. Container is destroyed.
    record_custody_event(
        unit_id="TEST-LIFECYCLE-001",
        event_type="CONTAINER_DESTROYED",
        actor_id="EMP-PHARMACY",
        actor_role="PHARMACY",
        from_custodian_id="PHARMACY-001",
    )

    # Verify final state and complete audit history.
    with database.get_connection() as connection:
        unit = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            ("TEST-LIFECYCLE-001",),
        ).fetchone()

        events = connection.execute(
            """
            SELECT * FROM custody_events
            WHERE unit_id = ?
            ORDER BY event_id
            """,
            ("TEST-LIFECYCLE-001",),
        ).fetchall()

    assert unit["status"] == "CONTAINER_DESTROYED"
    assert unit["current_custodian_id"] == "PHARMACY-001"
    assert len(events) == 9

def test_receipt_by_wrong_destination_rejected():
    register_unit(
        unit_id="TEST-WRONG-RECEIVER-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-2026-001",
        expiry_date="2027-12-31",
    )

    # Manufacturer ships the medicine to DISTRIBUTOR-001.
    record_custody_event(
        unit_id="TEST-WRONG-RECEIVER-001",
        event_type="SHIPPED",
        actor_id="USER-MANUFACTURER-001",
        actor_role="MANUFACTURER",
        from_custodian_id="MANUFACTURER-001",
        to_custodian_id="DISTRIBUTOR-001",
    )

    # An incorrect distributor attempts to receive it.
    with pytest.raises(
        ValueError,
        match="Receiving custodian does not match shipment destination",
    ):
        record_custody_event(
            unit_id="TEST-WRONG-RECEIVER-001",
            event_type="RECEIVED_BY_DISTRIBUTOR",
            actor_id="USER-DISTRIBUTOR-999",
            actor_role="DISTRIBUTOR",
            from_custodian_id="MANUFACTURER-001",
            to_custodian_id="DISTRIBUTOR-999",
        )

def test_invalid_lifecycle_transition_rejected():
    register_unit(
        unit_id="TEST-INVALID-TRANSITION-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-2026-001",
        expiry_date="2027-12-31",
    )

    with pytest.raises(
        ValueError,
        match="Invalid lifecycle transition",
    ):
        record_custody_event(
            unit_id="TEST-INVALID-TRANSITION-001",
            event_type="ADMINISTERED",
            actor_id="USER-PHARMACY-001",
            actor_role="PHARMACY",
            from_custodian_id="PHARMACY-001",
        )

def test_failed_custody_event_does_not_change_unit_status():
    register_unit(
        unit_id="TEST-TRANSACTION-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-2026-001",
        expiry_date="2027-12-31",
    )

    with pytest.raises(ValueError):
        record_custody_event(
            unit_id="TEST-TRANSACTION-001",
            event_type="ADMINISTERED",
            actor_id="USER-PHARMACY-001",
            actor_role="PHARMACY",
            from_custodian_id="PHARMACY-001",
        )

    with database.get_connection() as connection:
        unit = connection.execute(
            """
            SELECT status, current_custodian_id
            FROM units
            WHERE unit_id = ?
            """,
            ("TEST-TRANSACTION-001",),
        ).fetchone()

        events = connection.execute(
            """
            SELECT COUNT(*)
            FROM custody_events
            WHERE unit_id = ?
            """,
            ("TEST-TRANSACTION-001",),
        ).fetchone()[0]

    assert unit["status"] == "MANUFACTURED"
    assert unit["current_custodian_id"] is None
    assert events == 0

def test_database_failure_rolls_back_custody_transaction():
    register_unit(
        unit_id="TEST-ROLLBACK-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-2026-001",
        expiry_date="2027-12-31",
    )

    # Create a trigger that deliberately rejects the custody event.
    with database.get_connection() as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_test_custody_event
            BEFORE INSERT ON custody_events
            WHEN NEW.unit_id = 'TEST-ROLLBACK-001'
            BEGIN
                SELECT RAISE(ABORT, 'Simulated database failure');
            END;
            """
        )

    # Attempt to ship the medicine. The database will reject the insert.
    with pytest.raises(
        sqlite3.IntegrityError,
        match="Simulated database failure",
    ):
        record_custody_event(
            unit_id="TEST-ROLLBACK-001",
            event_type="SHIPPED",
            actor_id="USER-MANUFACTURER-001",
            actor_role="MANUFACTURER",
            from_custodian_id="MANUFACTURER-001",
            to_custodian_id="DISTRIBUTOR-001",
        )

    # Verify that the unit remains unchanged.
    with database.get_connection() as connection:
        unit = connection.execute(
            """
            SELECT status, current_custodian_id
            FROM units
            WHERE unit_id = ?
            """,
            ("TEST-ROLLBACK-001",),
        ).fetchone()

        event_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM custody_events
            WHERE unit_id = ?
            """,
            ("TEST-ROLLBACK-001",),
        ).fetchone()[0]

    assert unit["status"] == "MANUFACTURED"
    assert unit["current_custodian_id"] is None
    assert event_count == 0

def test_concurrent_shipments_only_one_succeeds():
    register_unit(
        unit_id="TEST-CONCURRENT-001",
        product_id="MED-001",
        batch_no="BATCH-001",
        expiry_date="2027-12-31",
    )

    barrier = Barrier(2)

    def attempt_shipment(idempotency_key):
        barrier.wait()

        return record_custody_event(
            unit_id="TEST-CONCURRENT-001",
            event_type="SHIPPED",
            actor_id="manufacturer-user",
            actor_role="MANUFACTURER",
            from_custodian_id="MANUFACTURER-001",
            to_custodian_id="DISTRIBUTOR-001",
            idempotency_key=idempotency_key,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(attempt_shipment, "CONCURRENT-KEY-001"),
            executor.submit(attempt_shipment, "CONCURRENT-KEY-002"),
        ]

        results = []
        failures = []

        for future in futures:
            try:
                results.append(future.result())
            except ValueError as error:
                failures.append(error)

    assert len(results) == 1
    assert len(failures) == 1

    with database.get_connection() as connection:
        unit = connection.execute(
            "SELECT status FROM units WHERE unit_id = ?",
            ("TEST-CONCURRENT-001",),
        ).fetchone()

        event_count = connection.execute(
            "SELECT COUNT(*) FROM custody_events WHERE unit_id = ?",
            ("TEST-CONCURRENT-001",),
        ).fetchone()[0]

    assert unit["status"] == "IN_TRANSIT"
    assert event_count == 1
