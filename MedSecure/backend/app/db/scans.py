
from datetime import datetime, timezone

from app.db.database import get_connection



def record_scan(
    scan_result: str,
    signature_valid: bool | None,
    online_status: str = "ONLINE",
    unit_id: str | None = None,
    device_id: str | None = None,
    location_id: str | None = None,
    client_scan_id: str | None = None,
    signed_payload: str | None = None,
    scanned_at: str | None = None,
    synced_at: str | None = None,
) -> dict:
    """Record a scan, safely handling offline synchronization retries."""

    scan_result = scan_result.strip().upper()
    online_status = online_status.strip().upper()

    if not scan_result:
        raise ValueError("Scan result is required")

    if not online_status:
        raise ValueError("Online status is required")

    if signature_valid not in (True, False, None):
        raise ValueError("Invalid signature verification value")

    if client_scan_id is not None:
        client_scan_id = client_scan_id.strip()
        if not client_scan_id:
            raise ValueError("Client scan ID cannot be empty")
        if not signed_payload:
            raise ValueError("Signed payload is required for synchronized scans")

    scanned_at = scanned_at or datetime.now(timezone.utc).isoformat()
    synced_at = synced_at or (
        datetime.now(timezone.utc).isoformat()
        if client_scan_id else None
    )

    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")

        # Return the original record when the same scan is uploaded again.
        if client_scan_id:
            existing = connection.execute(
                "SELECT * FROM scan_logs WHERE client_scan_id = ?",
                (client_scan_id,),
            ).fetchone()

            if existing:
                if existing["signed_payload"] != signed_payload:
                    raise ValueError(
                        "Client scan ID was already used with another payload"
                    )
                return dict(existing)

        # Associate only registered medicine units.
        if unit_id is not None:
            unit = connection.execute(
                "SELECT unit_id FROM units WHERE unit_id = ?",
                (unit_id,),
            ).fetchone()

            if unit is None:
                unit_id = None

        cursor = connection.execute(
            """
            INSERT INTO scan_logs (
                unit_id,
                scan_result,
                signature_valid,
                online_status,
                device_id,
                location_id,
                scanned_at,
                client_scan_id,
                signed_payload,
                synced_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                unit_id,
                scan_result,
                None if signature_valid is None else int(signature_valid),
                online_status,
                device_id,
                location_id,
                scanned_at,
                client_scan_id,
                signed_payload,
                synced_at,
            ),
        )

        scan = connection.execute(
            "SELECT * FROM scan_logs WHERE scan_id = ?",
            (cursor.lastrowid,),
        ).fetchone()

    return dict(scan)


    scan_result = scan_result.strip().upper()
    online_status = online_status.strip().upper()

    if not scan_result:
        raise ValueError("Scan result is required")

    if not online_status:
        raise ValueError("Online status is required")

    if signature_valid not in (True, False, None):
        raise ValueError("Invalid signature verification value")

    scanned_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        # Only associate a scan with a unit that exists in our registry.
        if unit_id is not None:
            unit = connection.execute(
                "SELECT unit_id FROM units WHERE unit_id = ?",
                (unit_id,),
            ).fetchone()

            if unit is None:
                unit_id = None

        cursor = connection.execute(
            """
            INSERT INTO scan_logs (
                unit_id,
                scan_result,
                signature_valid,
                online_status,
                device_id,
                location_id,
                scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                unit_id,
                scan_result,
                None if signature_valid is None else int(signature_valid),
                online_status,
                device_id,
                location_id,
                scanned_at,
            ),
        )

        scan = connection.execute(
            "SELECT * FROM scan_logs WHERE scan_id = ?",
            (cursor.lastrowid,),
        ).fetchone()

    return dict(scan)


def list_scans(
    unit_id: str | None = None,
    limit: int = 100,
) -> list[dict]:
    """Retrieve recent scan records."""

    if not 1 <= limit <= 500:
        raise ValueError("Limit must be between 1 and 500")

    with get_connection() as connection:
        if unit_id:
            rows = connection.execute(
                """
                SELECT * FROM scan_logs
                WHERE unit_id = ?
                ORDER BY scanned_at DESC, scan_id DESC
                LIMIT ?
                """,
                (unit_id, limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT * FROM scan_logs
                ORDER BY scanned_at DESC, scan_id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    return [dict(row) for row in rows]
