
from app.db.database import get_connection


def build_scanner_response(verification: dict) -> dict:
    """Build the scanner UI response using verified registry and custody data."""

    result = verification.get("result")
    unit_id = verification.get("unit_id")

    response = {
        "status": "SUSPICIOUS",
        "title": "Medicine Verification Failed",
        "reason": verification.get("message", "Verification failed."),
        "unit_id": unit_id,
        "batch": verification.get("batch_no"),
        "expiry": verification.get("expiry_date"),
        "attack_type": result,
        "timeline": [],
    }

    # A recalled batch must never be shown as safe.
    if result == "BATCH_RECALLED":
        response.update({
            "status": "RECALLED",
            "title": "Recalled Medicine - Do Not Dispense",
            "reason": verification.get(
                "message",
                "This medicine belongs to a recalled batch.",
            ),
            "attack_type": "BATCH_RECALLED",
        })
        return response

    # Invalid signatures, payloads, issuers and registry mismatches
    # must not proceed to custody verification.
    if result != "VERIFIED" or not unit_id:
        return response

    # Retrieve the registered unit and its recorded custody history.
    with get_connection() as connection:
        unit = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            (unit_id,),
        ).fetchone()

        if unit is None:
            return response

        events = connection.execute(
            """
            SELECT *
            FROM custody_events
            WHERE unit_id = ?
            ORDER BY event_id ASC
            """,
            (unit_id,),
        ).fetchall()

    unit = dict(unit)
    events = [dict(event) for event in events]

    response.update({
        "batch": unit["batch_no"],
        "expiry": unit["expiry_date"],
        "timeline": [],
    })

    # A registered medicine without custody events is not
    # eligible for a complete custody verification claim.
    if not events:
        response.update({
            "status": "PENDING_CUSTODY",
            "title": "Authentic QR - Custody Pending",
            "reason": (
                "The digital signature and registry match, "
                "but no custody events have been recorded."
            ),
            "attack_type": None,
        })
        return response

    current_custodian = None
    pending_destination = None
    chain_valid = True

    event_names = {
        "SHIPPED": "Shipped",
        "RECEIVED_BY_DISTRIBUTOR": "Received by Distributor",
        "RECEIVED_BY_HOSPITAL": "Received by Hospital",
        "RECEIVED_BY_PHARMACY": "Received by Pharmacy",
        "DISPENSED": "Dispensed",
        "ADMINISTERED": "Administered",
        "CONTAINER_DESTROYED": "Container Destroyed",
    }

    # Validate each custody event in recorded sequence.
    for event in events:
        event_type = event["event_type"]
        sender = event["from_custodian_id"]
        receiver = event["to_custodian_id"]

        if event_type == "SHIPPED":

            if not sender or not receiver or sender == receiver:
                chain_valid = False
                break

            if current_custodian is None:
                if event["actor_role"] != "MANUFACTURER":
                    chain_valid = False
                    break

                current_custodian = sender

            if (
                sender != current_custodian
                or pending_destination is not None
            ):
                chain_valid = False
                break

            pending_destination = receiver

        elif event_type.startswith("RECEIVED_BY_"):

            if (
                pending_destination is None
                or sender != current_custodian
                or receiver != pending_destination
            ):
                chain_valid = False
                break

            current_custodian = receiver
            pending_destination = None

        elif event_type in {
            "DISPENSED",
            "ADMINISTERED",
            "CONTAINER_DESTROYED",
        }:

            if (
                pending_destination is not None
                or not current_custodian
                or sender != current_custodian
                or receiver is not None
            ):
                chain_valid = False
                break

        else:
            chain_valid = False
            break

        stage = event_names.get(event_type, event_type)

        if sender and receiver:
            stage = f"{stage}: {sender} -> {receiver}"
        elif sender:
            stage = f"{stage}: {sender}"

        response["timeline"].append({
            "stage": stage,
            "actor": event["actor_id"],
            "timestamp": event["occurred_at"],
            "completed": True,
        })

    # A broken chain or disagreement with the registry is suspicious.
    if (
        not chain_valid
        or current_custodian != unit["current_custodian_id"]
    ):
        response.update({
            "status": "CUSTODY_MISMATCH",
            "title": "Custody Verification Failed",
            "reason": (
                "The recorded custody events do not form a consistent "
                "handoff chain. Do not rely on this medicine's custody record."
            ),
            "attack_type": "CUSTODY_MISMATCH",
        })
        return response

    # A shipment without a matching receipt is pending, not automatically
    # evidence of tampering.
    if pending_destination is not None:
        if response["timeline"]:
            response["timeline"][-1]["completed"] = False

        response.update({
            "status": "PENDING_CUSTODY",
            "title": "Authentic QR - Receipt Pending",
            "reason": (
                "The medicine has been shipped, but the receiving "
                "custodian has not yet confirmed receipt."
            ),
            "attack_type": None,
        })
        return response

    # All custody events and the current registry custodian agree.
    response.update({
        "status": "VERIFIED",
        "title": "Authentic Unit - Custody Logged",
        "reason": (
            "Ed25519 signature valid, registry matched, "
            "and custody handoffs verified."
        ),
        "attack_type": None,
    })

    return response
