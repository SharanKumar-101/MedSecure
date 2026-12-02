
from datetime import datetime, timezone

from app.db.database import get_connection


def recall_batch(
    batch_no: str,
    reason: str,
    issued_by: str,
    issued_by_role: str,
) -> dict:
    """
    Recall every medicine unit belonging to a batch.

    Does not overwrite individual unit lifecycle statuses.
    """

    batch_no = batch_no.strip()
    reason = reason.strip()
    issued_by = issued_by.strip()
    issued_by_role = issued_by_role.strip().upper()

    if not batch_no:
        raise ValueError("Batch number is required")

    if not reason:
        raise ValueError("Recall reason is required")

    if not issued_by:
        raise ValueError("Issuer is required")

    if issued_by_role != "MANUFACTURER":
        raise ValueError("Only manufacturers can issue batch recalls")

    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")

        units = connection.execute(
            """
            SELECT unit_id, product_id, batch_no, status
            FROM units
            WHERE batch_no = ?
            ORDER BY unit_id
            """,
            (batch_no,),
        ).fetchall()

        if not units:
            raise ValueError(
                f"No registered medicine units found for batch {batch_no}"
            )

        existing = connection.execute(
            """
            SELECT *
            FROM recalls
            WHERE batch_no = ?
              AND status = 'ACTIVE'
            """,
            (batch_no,),
        ).fetchone()

        if existing:
            raise ValueError(
                f"Batch {batch_no} already has an active recall"
            )

        created_at = datetime.now(timezone.utc).isoformat()

        cursor = connection.execute(
            """
            INSERT INTO recalls (
                batch_no,
                reason,
                issued_by,
                issued_by_role,
                status,
                created_at
            )
            VALUES (?, ?, ?, ?, 'ACTIVE', ?)
            """,
            (
                batch_no,
                reason,
                issued_by,
                issued_by_role,
                created_at,
            ),
        )

        recall_id = cursor.lastrowid

        return {
            "recall_id": recall_id,
            "batch_no": batch_no,
            "reason": reason,
            "issued_by": issued_by,
            "status": "ACTIVE",
            "created_at": created_at,
            "affected_unit_count": len(units),
            "affected_units": [dict(unit) for unit in units],
        }
