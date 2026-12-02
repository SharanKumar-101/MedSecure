
from datetime import datetime, timezone
import sqlite3

from app.db.database import get_connection


def register_unit(
    unit_id: str,
    product_id: str,
    batch_no: str,
    expiry_date: str,
) -> dict:
    """Register one uniquely identified medicine unit."""

    unit_id = unit_id.strip()
    product_id = product_id.strip()
    batch_no = batch_no.strip()
    expiry_date = expiry_date.strip()

    if not all([unit_id, product_id, batch_no, expiry_date]):
        raise ValueError("All medicine unit fields are required")

    try:
        parsed_expiry = datetime.strptime(expiry_date, "%Y-%m-%d")

        if parsed_expiry.strftime("%Y-%m-%d") != expiry_date:
            raise ValueError

    except ValueError:
        raise ValueError(
            "Expiry date must be a valid date in YYYY-MM-DD format"
        ) from None

    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO units (
                unit_id,
                product_id,
                batch_no,
                expiry_date,
                status,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, 'MANUFACTURED', ?, ?)
            """,
            (
                unit_id,
                product_id,
                batch_no,
                expiry_date,
                now,
                now,
            ),
        )

        row = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            (unit_id,),
        ).fetchone()

        return dict(row)


def record_custody_event(
    unit_id: str,
    event_type: str,
    actor_id: str,
    actor_role: str,
    from_custodian_id: str | None = None,
    to_custodian_id: str | None = None,
    location_id: str | None = None,
    occurred_at: str | None = None,
    idempotency_key: str | None = None,
) -> dict:
    """Record a custody event and update the medicine lifecycle."""

    unit_id = unit_id.strip()
    event_type = event_type.strip().upper()
    actor_id = actor_id.strip()
    actor_role = actor_role.strip().upper()

    if not all([unit_id, event_type, actor_id, actor_role]):
        raise ValueError("Required custody event fields are missing")

    if from_custodian_id is not None:
        from_custodian_id = from_custodian_id.strip()

    if to_custodian_id is not None:
        to_custodian_id = to_custodian_id.strip()

    if location_id is not None:
        location_id = location_id.strip()

    if idempotency_key is not None:
        idempotency_key = idempotency_key.strip()

        if not idempotency_key:
            raise ValueError("Idempotency key cannot be empty")

    now = datetime.now(timezone.utc).isoformat()
    occurred_at = occurred_at or now

    transitions = {
        ("MANUFACTURED", "SHIPPED"): "IN_TRANSIT",
        ("AT_DISTRIBUTOR", "SHIPPED"): "IN_TRANSIT",
        ("AT_HOSPITAL", "SHIPPED"): "IN_TRANSIT",
        ("IN_TRANSIT", "RECEIVED_BY_DISTRIBUTOR"): "AT_DISTRIBUTOR",
        ("IN_TRANSIT", "RECEIVED_BY_HOSPITAL"): "AT_HOSPITAL",
        ("IN_TRANSIT", "RECEIVED_BY_PHARMACY"): "AT_PHARMACY",
        ("AT_PHARMACY", "DISPENSED"): "DISPENSED",
        ("DISPENSED", "ADMINISTERED"): "ADMINISTERED",
        ("ADMINISTERED", "CONTAINER_DESTROYED"): "CONTAINER_DESTROYED",
    }

    expected_roles = {
        "SHIPPED": {
            "MANUFACTURED": "MANUFACTURER",
            "AT_DISTRIBUTOR": "DISTRIBUTOR",
            "AT_HOSPITAL": "HOSPITAL",
        },
        "RECEIVED_BY_DISTRIBUTOR": "DISTRIBUTOR",
        "RECEIVED_BY_HOSPITAL": "HOSPITAL",
        "RECEIVED_BY_PHARMACY": "PHARMACY",
        "DISPENSED": "PHARMACY",
        "ADMINISTERED": {"PHARMACY", "HOSPITAL"},
        "CONTAINER_DESTROYED": {"PHARMACY", "HOSPITAL"},
    }

    with get_connection() as connection:

        # Acquire the SQLite write lock before reading the current state.
        # This serializes concurrent custody operations.
        connection.execute("BEGIN IMMEDIATE")

        # Reject duplicate requests.
        if idempotency_key:
            existing = connection.execute(
                """
                SELECT event_id
                FROM custody_events
                WHERE idempotency_key = ?
                """,
                (idempotency_key,),
            ).fetchone()

            if existing:
                raise sqlite3.IntegrityError(
                    "This custody request has already been recorded"
                )

        # Find the medicine unit.
        unit = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            (unit_id,),
        ).fetchone()

        if unit is None:
            raise ValueError("Medicine unit does not exist")

        current_status = unit["status"]
        current_custodian = unit["current_custodian_id"]

        transition_key = (current_status, event_type)

        if transition_key not in transitions:
            raise ValueError(
                f"Invalid lifecycle transition: "
                f"{current_status} -> {event_type}"
            )

        new_status = transitions[transition_key]

        # Validate the role performing the operation.
        required_role = expected_roles[event_type]

        if event_type == "SHIPPED":
            required_role = required_role[current_status]

        if isinstance(required_role, set):
            role_valid = actor_role in required_role
        else:
            role_valid = actor_role == required_role

        if not role_valid:
            raise ValueError(
                f"Role {actor_role} cannot perform {event_type}"
            )

        # Validate shipment and receipt custodians.
        if event_type == "SHIPPED":

            if not from_custodian_id or not to_custodian_id:
                raise ValueError(
                    "Shipment requires sender and receiver custodians"
                )

            if from_custodian_id == to_custodian_id:
                raise ValueError(
                    "Sender and receiver must be different"
                )

            if current_custodian is not None:
                if from_custodian_id != current_custodian:
                    raise ValueError(
                        "Shipment sender is not the current custodian"
                    )

            # The manufacturer becomes the initial custodian
            # when the first shipment is dispatched.
            if current_custodian is None:
                current_custodian = from_custodian_id

        elif event_type.startswith("RECEIVED_BY_"):

            if not from_custodian_id or not to_custodian_id:
                raise ValueError(
                    "Receipt requires sender and receiver custodians"
                )

            if from_custodian_id != current_custodian:
                raise ValueError(
                    "Receipt sender does not match current custodian"
                )

            if from_custodian_id == to_custodian_id:
                raise ValueError(
                    "Sender and receiver must be different"
                )

            # Verify that the receiving custodian matches
            # the destination recorded in the latest shipment.
            shipment = connection.execute(
                """
                SELECT to_custodian_id
                FROM custody_events
                WHERE unit_id = ?
                  AND event_type = 'SHIPPED'
                ORDER BY event_id DESC
                LIMIT 1
                """,
                (unit_id,),
            ).fetchone()

            if shipment is None:
                raise ValueError("No matching shipment found")

            if shipment["to_custodian_id"] != to_custodian_id:
                raise ValueError(
                    "Receiving custodian does not match shipment destination"
                )

            current_custodian = to_custodian_id

        else:
            # Dispensing, administration and destruction must
            # be performed by the current custodian.
            if not current_custodian:
                raise ValueError("Medicine has no recorded custodian")

            if from_custodian_id != current_custodian:
                raise ValueError(
                    "Actor must identify the current custodian"
                )

            if to_custodian_id is not None:
                raise ValueError(
                    "This event must not specify a receiving custodian"
                )

        # Insert the custody event.
        cursor = connection.execute(
            """
            INSERT INTO custody_events (
                unit_id,
                event_type,
                from_custodian_id,
                to_custodian_id,
                actor_id,
                actor_role,
                location_id,
                occurred_at,
                recorded_at,
                idempotency_key
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                unit_id,
                event_type,
                from_custodian_id,
                to_custodian_id,
                actor_id,
                actor_role,
                location_id,
                occurred_at,
                now,
                idempotency_key,
            ),
        )

        # Update the medicine's lifecycle status and custodian.
        connection.execute(
            """
            UPDATE units
            SET status = ?,
                current_custodian_id = ?,
                updated_at = ?
            WHERE unit_id = ?
            """,
            (
                new_status,
                current_custodian,
                now,
                unit_id,
            ),
        )

        # Retrieve and return the recorded event.
        event = connection.execute(
            """
            SELECT *
            FROM custody_events
            WHERE event_id = ?
            """,
            (cursor.lastrowid,),
        ).fetchone()

        return dict(event)
