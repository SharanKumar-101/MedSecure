
from datetime import datetime, timezone
import hashlib
import json
from datetime import timedelta
from app.db.database import get_connection


VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED"}


def create_incident(
    incident_type: str,
    severity: str,
    description: str,
    unit_id: str | None = None,
) -> dict:
    incident_type = incident_type.strip().upper()
    severity = severity.strip().upper()
    description = description.strip()

    if not incident_type:
        raise ValueError("Incident type is required")

    if severity not in VALID_SEVERITIES:
        raise ValueError("Invalid incident severity")

    if not description:
        raise ValueError("Incident description is required")

    created_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        if unit_id is not None:
            unit = connection.execute(
                "SELECT unit_id FROM units WHERE unit_id = ?",
                (unit_id,),
            ).fetchone()

            if unit is None:
                raise ValueError("Medicine unit does not exist")

        cursor = connection.execute(
            """
            INSERT INTO incidents (
                unit_id,
                incident_type,
                severity,
                status,
                description,
                created_at
            )
            VALUES (?, ?, ?, 'OPEN', ?, ?)
            """,
            (
                unit_id,
                incident_type,
                severity,
                description,
                created_at,
            ),
        )

        incident = connection.execute(
            "SELECT * FROM incidents WHERE incident_id = ?",
            (cursor.lastrowid,),
        ).fetchone()

    return dict(incident)


def get_incident(incident_id: int) -> dict | None:
    with get_connection() as connection:
        incident = connection.execute(
            "SELECT * FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()

    return dict(incident) if incident else None


def list_incidents(status: str | None = None) -> list[dict]:
    if status is not None:
        status = status.strip().upper()

        if status not in VALID_STATUSES:
            raise ValueError("Invalid incident status")

    with get_connection() as connection:
        if status:
            rows = connection.execute(
                """
                SELECT * FROM incidents
                WHERE status = ?
                ORDER BY incident_id DESC
                """,
                (status,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT * FROM incidents
                ORDER BY incident_id DESC
                """
            ).fetchall()

    return [dict(row) for row in rows]


def update_incident_status(
    incident_id: int,
    new_status: str,
) -> dict:
    new_status = new_status.strip().upper()

    if new_status not in VALID_STATUSES:
        raise ValueError("Invalid incident status")

    resolved_at = (
        datetime.now(timezone.utc).isoformat()
        if new_status == "RESOLVED"
        else None
    )

    with get_connection() as connection:
        incident = connection.execute(
            "SELECT * FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise ValueError("Incident does not exist")

        connection.execute(
            """
            UPDATE incidents
            SET status = ?, resolved_at = ?
            WHERE incident_id = ?
            """,
            (new_status, resolved_at, incident_id),
        )

        updated = connection.execute(
            "SELECT * FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()

    return dict(updated)

def create_or_reuse_scan_incident(
    verification_result: dict,
    signed_payload: dict,
) -> dict | None:
    """Create an incident for a suspicious QR scan, avoiding duplicates."""

    result = verification_result.get("result")

    severity_map = {
        "INVALID_SIGNATURE": "HIGH",
        "INVALID_PAYLOAD": "MEDIUM",
        "UNTRUSTED_ISSUER": "HIGH",
        "NOT_REGISTERED": "HIGH",
        "REGISTRY_MISMATCH": "HIGH",
        "BATCH_RECALLED": "CRITICAL",
    }

    severity = severity_map.get(result)

    # Authentic scans must not create suspicious-scan incidents.
    if severity is None:
        return None

    # Generate a stable fingerprint for this exact QR payload.
    canonical_payload = json.dumps(
        signed_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    fingerprint = hashlib.sha256(
        canonical_payload.encode("utf-8")
    ).hexdigest()

    description = (
        f"Automatic suspicious QR scan. "
        f"Verification result: {result}. "
        f"Details: {verification_result.get('message', '')}. "
        f"Fingerprint: {fingerprint}"
    )

    # Only use a unit ID supplied by the verification service.
    unit_id = verification_result.get("unit_id")

    now = datetime.now(timezone.utc)
    created_at = now.isoformat()
    cutoff = (
        now - timedelta(minutes=5)
    ).isoformat()

    with get_connection() as connection:
        # Serialize duplicate checks to prevent concurrent duplicate incidents.
        connection.execute("BEGIN IMMEDIATE")

        if unit_id is None:
            existing = connection.execute(
                """
                SELECT * FROM incidents
                WHERE incident_type = 'SUSPICIOUS_QR_SCAN'
                  AND unit_id IS NULL
                  AND description = ?
                  AND status IN ('OPEN', 'INVESTIGATING')
                  AND created_at >= ?
                ORDER BY incident_id DESC
                LIMIT 1
                """,
                (description, cutoff),
            ).fetchone()
        else:
            existing = connection.execute(
                """
                SELECT * FROM incidents
                WHERE incident_type = 'SUSPICIOUS_QR_SCAN'
                  AND unit_id = ?
                  AND description = ?
                  AND status IN ('OPEN', 'INVESTIGATING')
                  AND created_at >= ?
                ORDER BY incident_id DESC
                LIMIT 1
                """,
                (unit_id, description, cutoff),
            ).fetchone()

        if existing is not None:
            return dict(existing)

        cursor = connection.execute(
            """
            INSERT INTO incidents (
                unit_id,
                incident_type,
                severity,
                status,
                description,
                created_at
            )
            VALUES (?, 'SUSPICIOUS_QR_SCAN', ?, 'OPEN', ?, ?)
            """,
            (unit_id, severity, description, created_at),
        )

        incident = connection.execute(
            "SELECT * FROM incidents WHERE incident_id = ?",
            (cursor.lastrowid,),
        ).fetchone()

    return dict(incident)
