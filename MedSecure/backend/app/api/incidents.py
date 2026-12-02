
from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.api.auth import get_current_actor
from app.api.schemas import (
    IncidentCreateRequest,
    IncidentStatusUpdateRequest,
)
from app.db.incidents import (
    create_incident,
    get_incident,
    list_incidents,
    update_incident_status,
)

router = APIRouter(tags=["Incidents"])


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
def report_incident(
    request: IncidentCreateRequest,
    actor: dict = Depends(get_current_actor),
):
    try:
        incident = create_incident(
            incident_type=request.incident_type,
            severity=request.severity,
            description=request.description,
            unit_id=request.unit_id,
        )
        return {
            "message": "Incident reported successfully",
            "reported_by": actor["actor_id"],
            "incident": incident,
        }
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/incidents")
def fetch_incidents(
    incident_status: str | None = Query(default=None, alias="status"),
    actor: dict = Depends(get_current_actor),
):
    try:
        incidents = list_incidents(status=incident_status)
        return {
            "count": len(incidents),
            "incidents": incidents,
        }
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/incidents/{incident_id}")
def fetch_incident(
    incident_id: int,
    actor: dict = Depends(get_current_actor),
):
    incident = get_incident(incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return incident


@router.patch("/incidents/{incident_id}/status")
def change_incident_status(
    incident_id: int,
    request: IncidentStatusUpdateRequest,
    actor: dict = Depends(get_current_actor),
):
    try:
        incident = update_incident_status(
            incident_id=incident_id,
            new_status=request.status,
        )
        return {
            "message": "Incident status updated successfully",
            "updated_by": actor["actor_id"],
            "incident": incident,
        }
    except ValueError as error:
        message = str(error)

        if "not found" in message.lower():
            raise HTTPException(status_code=404, detail=message)

        raise HTTPException(status_code=400, detail=message)
