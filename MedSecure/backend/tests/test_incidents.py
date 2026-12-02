
import pytest

from app.db import database
from app.db.incidents import (
    create_incident,
    get_incident,
    list_incidents,
    update_incident_status,
    create_or_reuse_scan_incident,
)


@pytest.fixture(autouse=True)
def setup_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_incidents.db"

    monkeypatch.setattr(database, "DB_PATH", test_db)
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)

    database.initialize_database()


def register_test_unit():
    from app.db.registry import register_unit

    register_unit(
        unit_id="MEDSECURE-INCIDENT-001",
        product_id="MED-PAR-500",
        batch_no="BATCH-INCIDENT-001",
        expiry_date="2027-12-31",
    )


def test_create_incident_success():
    register_test_unit()

    incident = create_incident(
        incident_type="SUSPICIOUS_QR",
        severity="HIGH",
        description="Medicine QR verification failed.",
        unit_id="MEDSECURE-INCIDENT-001",
    )

    assert incident["incident_type"] == "SUSPICIOUS_QR"
    assert incident["severity"] == "HIGH"
    assert incident["status"] == "OPEN"
    assert incident["unit_id"] == "MEDSECURE-INCIDENT-001"


def test_create_incident_without_unit():
    incident = create_incident(
        incident_type="SYSTEM_ALERT",
        severity="LOW",
        description="Unusual scanning activity detected.",
    )

    assert incident["unit_id"] is None
    assert incident["status"] == "OPEN"


def test_create_incident_rejects_invalid_severity():
    with pytest.raises(ValueError, match="Invalid incident severity"):
        create_incident(
            incident_type="SUSPICIOUS_QR",
            severity="EXTREME",
            description="Invalid severity test.",
        )


def test_create_incident_rejects_unknown_unit():
    with pytest.raises(ValueError, match="Medicine unit does not exist"):
        create_incident(
            incident_type="SUSPICIOUS_QR",
            severity="HIGH",
            description="Unknown unit test.",
            unit_id="UNKNOWN-UNIT",
        )


def test_get_incident():
    created = create_incident(
        incident_type="INVALID_SIGNATURE",
        severity="CRITICAL",
        description="Digital signature verification failed.",
    )

    retrieved = get_incident(created["incident_id"])

    assert retrieved is not None
    assert retrieved["incident_id"] == created["incident_id"]


def test_get_unknown_incident():
    assert get_incident(9999) is None


def test_list_incidents():
    create_incident(
        incident_type="SUSPICIOUS_QR",
        severity="HIGH",
        description="Suspicious QR detected.",
    )

    create_incident(
        incident_type="SYSTEM_ALERT",
        severity="LOW",
        description="System alert.",
    )

    incidents = list_incidents()

    assert len(incidents) == 2


def test_filter_incidents_by_status():
    incident = create_incident(
        incident_type="SUSPICIOUS_QR",
        severity="HIGH",
        description="Suspicious QR detected.",
    )

    update_incident_status(
        incident["incident_id"],
        "INVESTIGATING",
    )

    open_incidents = list_incidents(status="OPEN")
    investigating_incidents = list_incidents(
        status="INVESTIGATING"
    )

    assert len(open_incidents) == 0
    assert len(investigating_incidents) == 1


def test_update_incident_status_to_resolved():
    incident = create_incident(
        incident_type="INVALID_SIGNATURE",
        severity="CRITICAL",
        description="Signature verification failed.",
    )

    updated = update_incident_status(
        incident["incident_id"],
        "RESOLVED",
    )

    assert updated["status"] == "RESOLVED"
    assert updated["resolved_at"] is not None


def test_update_unknown_incident_rejected():
    with pytest.raises(ValueError, match="Incident does not exist"):
        update_incident_status(9999, "RESOLVED")


def test_invalid_incident_status_rejected():
    with pytest.raises(ValueError, match="Invalid incident status"):
        list_incidents(status="CLOSED")

def test_suspicious_scan_creates_automatic_incident():
    verification_result = {
        "result": "NOT_REGISTERED",
        "signature_valid": True,
        "registry_match": False,
        "message": "Medicine unit does not exist in registry",
    }

    signed_payload = {
        "unit_id": "MEDSECURE-UNKNOWN-001",
        "signature": "test-signature",
    }

    incident = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    assert incident is not None
    assert incident["incident_type"] == "SUSPICIOUS_QR_SCAN"
    assert incident["severity"] == "HIGH"
    assert incident["status"] == "OPEN"
    assert incident["unit_id"] is None


def test_repeated_suspicious_scan_reuses_incident():
    verification_result = {
        "result": "NOT_REGISTERED",
        "signature_valid": True,
        "registry_match": False,
        "message": "Medicine unit does not exist in registry",
    }

    signed_payload = {
        "unit_id": "MEDSECURE-UNKNOWN-002",
        "signature": "test-signature",
    }

    first = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    second = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    assert first["incident_id"] == second["incident_id"]

    incidents = list_incidents()
    assert len(incidents) == 1


def test_verified_scan_does_not_create_incident():
    verification_result = {
        "result": "VERIFIED",
        "signature_valid": True,
        "registry_match": True,
        "message": "Digital signature and registry verified",
    }

    signed_payload = {
        "unit_id": "MEDSECURE-VALID-001",
        "signature": "test-signature",
    }

    incident = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    assert incident is None
    assert list_incidents() == []


def test_resolved_incident_does_not_block_new_incident():
    verification_result = {
        "result": "NOT_REGISTERED",
        "signature_valid": True,
        "registry_match": False,
        "message": "Medicine unit does not exist in registry",
    }

    signed_payload = {
        "unit_id": "MEDSECURE-UNKNOWN-003",
        "signature": "test-signature",
    }

    first = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    update_incident_status(
        first["incident_id"],
        "RESOLVED",
    )

    second = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    assert second["incident_id"] != first["incident_id"]
    assert second["status"] == "OPEN"


def test_recalled_batch_creates_critical_incident():
    register_test_unit()

    verification_result = {
        "result": "BATCH_RECALLED",
        "signature_valid": True,
        "registry_match": True,
        "unit_id": "MEDSECURE-INCIDENT-001",
        "product_id": "MED-PAR-500",
        "batch_no": "BATCH-INCIDENT-001",
        "message": "This medicine belongs to an actively recalled batch.",
    }

    signed_payload = {
        "unit_id": "MEDSECURE-INCIDENT-001",
        "batch_no": "BATCH-INCIDENT-001",
        "signature": "test-signature",
    }

    incident = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    assert incident is not None
    assert incident["severity"] == "CRITICAL"
    assert incident["incident_type"] == "SUSPICIOUS_QR_SCAN"
    assert incident["unit_id"] == "MEDSECURE-INCIDENT-001"


def test_repeated_recalled_batch_scan_reuses_incident():
    register_test_unit()

    verification_result = {
        "result": "BATCH_RECALLED",
        "signature_valid": True,
        "registry_match": True,
        "unit_id": "MEDSECURE-INCIDENT-001",
        "message": "Medicine batch has been recalled.",
    }

    signed_payload = {
        "unit_id": "MEDSECURE-INCIDENT-001",
        "signature": "test-signature",
    }

    first = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    second = create_or_reuse_scan_incident(
        verification_result,
        signed_payload,
    )

    assert first["incident_id"] == second["incident_id"]
    assert first["severity"] == "CRITICAL"
    assert len(list_incidents()) == 1
