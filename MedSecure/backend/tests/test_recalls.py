
import pytest

from app.db import database
from app.db.registry import register_unit
from app.db.recalls import recall_batch


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_medsecure.db"

    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)

    database.initialize_database()


def register_test_units():
    register_unit(
        unit_id="RECALL-UNIT-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-RECALL-001",
        expiry_date="2028-06-30",
    )

    register_unit(
        unit_id="RECALL-UNIT-002",
        product_id="MED-PAR-500",
        batch_no="BATCH-RECALL-001",
        expiry_date="2028-06-30",
    )


def test_successful_batch_recall():
    register_test_units()

    result = recall_batch(
        batch_no="BATCH-RECALL-001",
        reason="Quality inspection failure",
        issued_by="manufacturer-user",
        issued_by_role="MANUFACTURER",
    )

    assert result["batch_no"] == "BATCH-RECALL-001"
    assert result["status"] == "ACTIVE"
    assert result["affected_unit_count"] == 2
    assert len(result["affected_units"]) == 2


def test_duplicate_active_recall_is_rejected():
    register_test_units()

    recall_batch(
        batch_no="BATCH-RECALL-001",
        reason="Quality inspection failure",
        issued_by="manufacturer-user",
        issued_by_role="MANUFACTURER",
    )

    with pytest.raises(ValueError, match="already has an active recall"):
        recall_batch(
            batch_no="BATCH-RECALL-001",
            reason="Duplicate recall",
            issued_by="manufacturer-user",
            issued_by_role="MANUFACTURER",
        )


def test_non_manufacturer_cannot_issue_recall():
    register_test_units()

    with pytest.raises(ValueError, match="Only manufacturers"):
        recall_batch(
            batch_no="BATCH-RECALL-001",
            reason="Unauthorized recall",
            issued_by="pharmacy-user",
            issued_by_role="PHARMACY",
        )


def test_unknown_batch_cannot_be_recalled():
    with pytest.raises(ValueError, match="No registered medicine units"):
        recall_batch(
            batch_no="UNKNOWN-BATCH-999",
            reason="Test recall",
            issued_by="manufacturer-user",
            issued_by_role="MANUFACTURER",
        )


def test_recall_does_not_overwrite_unit_lifecycle_status():
    register_test_units()

    result = recall_batch(
        batch_no="BATCH-RECALL-001",
        reason="Lifecycle preservation test",
        issued_by="manufacturer-user",
        issued_by_role="MANUFACTURER",
    )

    from app.db.database import get_connection

    with get_connection() as connection:
        units = connection.execute(
            """
            SELECT unit_id, status
            FROM units
            WHERE batch_no = ?
            """,
            ("BATCH-RECALL-001",),
        ).fetchall()

    original_statuses = {
        unit["unit_id"]: unit["status"]
        for unit in result["affected_units"]
    }

    current_statuses = {
        unit["unit_id"]: unit["status"]
        for unit in units
    }

    assert current_statuses == original_statuses
