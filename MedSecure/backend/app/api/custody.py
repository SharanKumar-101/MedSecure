
import sqlite3

from fastapi import APIRouter, Depends, HTTPException

from app.api.auth import get_current_actor
from app.api.schemas import CustodyEventRequest
from app.db.database import get_connection
from app.db.registry import record_custody_event


router = APIRouter(tags=["Custody Management"])


@router.post("/units/{unit_id}/custody", status_code=201)
def create_custody_event(
    unit_id: str,
    request: CustodyEventRequest,
    actor: dict = Depends(get_current_actor),
):
    try:
        # Determine which custodian the authenticated actor represents.
        if request.event_type == "SHIPPED":
            if request.from_custodian_id != actor["custodian_id"]:
                raise HTTPException(
                    status_code=403,
                    detail="You can only ship medicines held by your organization",
                )

        elif request.event_type in {
            "RECEIVED_BY_DISTRIBUTOR",
            "RECEIVED_BY_HOSPITAL",
            "RECEIVED_BY_PHARMACY",
        }:
            if request.to_custodian_id != actor["custodian_id"]:
                raise HTTPException(
                    status_code=403,
                    detail="You can only receive medicines for your organization",
                )

        elif request.event_type in {
            "DISPENSED",
            "ADMINISTERED",
            "CONTAINER_DESTROYED",
        }:
            if request.from_custodian_id != actor["custodian_id"]:
                raise HTTPException(
                    status_code=403,
                    detail="You can only perform this action for your organization",
                )

        event = record_custody_event(
            unit_id=unit_id,
            event_type=request.event_type,
            actor_id=actor["actor_id"],
            actor_role=actor["actor_role"],
            from_custodian_id=request.from_custodian_id,
            to_custodian_id=request.to_custodian_id,
            location_id=request.location_id,
            occurred_at=(
                request.occurred_at.isoformat()
                if request.occurred_at
                else None
            ),
            idempotency_key=request.idempotency_key,
        )

        return {
            "message": "Custody event recorded successfully",
            "event": event,
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Custody event conflicts with an existing record",
        )


@router.get("/units/{unit_id}/history")
def get_custody_history(
    unit_id: str,
    actor: dict = Depends(get_current_actor),
):
    with get_connection() as connection:
        unit = connection.execute(
            "SELECT unit_id FROM units WHERE unit_id = ?",
            (unit_id,),
        ).fetchone()

        if unit is None:
            raise HTTPException(
                status_code=404,
                detail="Medicine unit not found",
            )

        events = connection.execute(
            """
            SELECT *
            FROM custody_events
            WHERE unit_id = ?
            ORDER BY event_id ASC
            """,
            (unit_id,),
        ).fetchall()

    return {
        "unit_id": unit_id,
        "total_events": len(events),
        "history": [dict(event) for event in events],
    }
