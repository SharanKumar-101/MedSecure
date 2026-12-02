
from fastapi import APIRouter, Depends, HTTPException, status

from app.api.auth import get_current_actor
from app.api.schemas import RecallCreateRequest
from app.db.recalls import recall_batch

router = APIRouter(tags=["Batch Recalls"])


@router.post(
    "/recalls/batches/{batch_no}",
    status_code=status.HTTP_201_CREATED,
)
def create_batch_recall(
    batch_no: str,
    request: RecallCreateRequest,
    actor: dict = Depends(get_current_actor),
):
    # Only authenticated manufacturers may issue recalls.
    if actor["actor_role"] != "MANUFACTURER":
        raise HTTPException(
            status_code=403,
            detail="Only manufacturers can issue batch recalls",
        )

    try:
        recall = recall_batch(
            batch_no=batch_no,
            reason=request.reason,
            issued_by=actor["actor_id"],
            issued_by_role=actor["actor_role"],
        )

        return {
            "message": "Batch recall issued successfully",
            "issued_by": actor["actor_id"],
            "recall": recall,
        }

    except ValueError as error:
        message = str(error)

        if "No registered medicine units" in message:
            raise HTTPException(status_code=404, detail=message)

        if "already has an active recall" in message:
            raise HTTPException(status_code=409, detail=message)

        raise HTTPException(status_code=400, detail=message)


@router.get("/recalls")
def fetch_recalls(
    actor: dict = Depends(get_current_actor),
):
    from app.db.database import get_connection

    with get_connection() as connection:
        recalls = connection.execute(
            """
            SELECT
                r.*,
                COUNT(u.unit_id) AS affected_unit_count
            FROM recalls r
            LEFT JOIN units u
                ON u.batch_no = r.batch_no
            GROUP BY r.recall_id
            ORDER BY r.created_at DESC, r.recall_id DESC
            """
        ).fetchall()

    return {
        "count": len(recalls),
        "recalls": [dict(recall) for recall in recalls],
    }
