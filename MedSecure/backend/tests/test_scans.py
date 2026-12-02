
import pytest

from app.db import database
from app.db.scans import record_scan, list_scans
from app.db.registry import register_unit


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_medsecure.db"

    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)

    database.initialize_database()


def register_test_unit(unit_id="MEDSECURE-SCAN-001"):
    register_unit(
        unit_id=unit_id,
        product_id="MED-PAR-500",
        batch_no="BATCH-SCAN-001",
        expiry_date="2028-06-30",
    )


def test_record_scan_success():
    register_test_unit()

    scan = record_scan(
        scan_result="VERIFIED",
        signature_valid=True,
        unit_id="MEDSECURE-SCAN-001",
        device_id="DEVICE-001",
        location_id="PHARMACY-001",
    )

    assert scan["scan_id"] == 1
    assert scan["unit_id"] == "MEDSECURE-SCAN-001"
    assert scan["scan_result"] == "VERIFIED"
    assert scan["signature_valid"] == 1
    assert scan["online_status"] == "ONLINE"
    assert scan["device_id"] == "DEVICE-001"
    assert scan["location_id"] == "PHARMACY-001"
    assert scan["scanned_at"]


def test_record_scan_with_unknown_unit():
    scan = record_scan(
        scan_result="NOT_REGISTERED",
        signature_valid=True,
        unit_id="UNKNOWN-UNIT-001",
    )

    # Unknown IDs must not violate the units foreign key.
    assert scan["unit_id"] is None
    assert scan["scan_result"] == "NOT_REGISTERED"


def test_record_scan_with_invalid_signature():
    scan = record_scan(
        scan_result="INVALID_SIGNATURE",
        signature_valid=False,
    )

    assert scan["signature_valid"] == 0
    assert scan["scan_result"] == "INVALID_SIGNATURE"


def test_list_scans_returns_recent_records():
    register_test_unit()

    record_scan(
        scan_result="VERIFIED",
        signature_valid=True,
        unit_id="MEDSECURE-SCAN-001",
    )
    record_scan(
        scan_result="INVALID_SIGNATURE",
        signature_valid=False,
    )

    scans = list_scans()

    assert len(scans) == 2
    assert scans[0]["scan_result"] == "INVALID_SIGNATURE"
    assert scans[1]["scan_result"] == "VERIFIED"


def test_list_scans_filters_by_unit():
    register_test_unit()

    record_scan(
        scan_result="VERIFIED",
        signature_valid=True,
        unit_id="MEDSECURE-SCAN-001",
    )
    record_scan(
        scan_result="NOT_REGISTERED",
        signature_valid=True,
        unit_id="UNKNOWN-UNIT-001",
    )

    scans = list_scans(unit_id="MEDSECURE-SCAN-001")

    assert len(scans) == 1
    assert scans[0]["unit_id"] == "MEDSECURE-SCAN-001"


def test_list_scans_rejects_invalid_limit():
    with pytest.raises(ValueError, match="Limit must be between 1 and 500"):
        list_scans(limit=501)
