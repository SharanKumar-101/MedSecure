
import json
from datetime import timezone
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.auth import get_current_actor
from app.api.schemas import OfflineScanSyncRequest
from app.core.qr_verification import verify_qr_payload
from app.db.incidents import create_or_reuse_scan_incident
from app.db.scans import list_scans, record_scan


router = APIRouter(tags=["Scan Logs"])


@router.get("/scans")
def fetch_scans(
    limit: int = Query(default=100, ge=1, le=500),
    actor: dict = Depends(get_current_actor),
):
    try:
        scans = list_scans(limit=limit)
        return {"count": len(scans), "scans": scans}
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/units/{unit_id}/scans")
def fetch_unit_scans(
    unit_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    actor: dict = Depends(get_current_actor),
):
    scans = list_scans(unit_id=unit_id, limit=limit)
    return {"unit_id": unit_id, "count": len(scans), "scans": scans}


@router.post("/scans/sync")
def synchronize_offline_scans(
    request: OfflineScanSyncRequest,
    actor: dict = Depends(get_current_actor),
):
    results = []

    for item in request.scans:
        try:
            payload_json = json.dumps(
                item.signed_payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )

            # The server independently verifies the original QR payload.
            verification = verify_qr_payload(item.signed_payload)

            scan = record_scan(
                scan_result=verification["result"],
                signature_valid=verification.get("signature_valid"),
                online_status="OFFLINE_SYNCED",
                unit_id=verification.get("unit_id"),
                device_id=item.device_id,
                location_id=item.location_id,
                client_scan_id=item.client_scan_id,
                signed_payload=payload_json,
                scanned_at=item.scanned_at.isoformat(),
                synced_at=datetime.now(timezone.utc).isoformat(),
            )

            # Create/reuse an incident only after the scan is accepted.
            create_or_reuse_scan_incident(
                verification_result=verification,
                signed_payload=item.signed_payload,
            )

            results.append({
                "client_scan_id": item.client_scan_id,
                "sync_status": "SYNCED",
                "scan_id": scan["scan_id"],
                "verification": verification,
            })

        except ValueError as error:
            results.append({
                "client_scan_id": item.client_scan_id,
                "sync_status": "REJECTED",
                "reason": str(error),
            })

        except Exception:
            results.append({
                "client_scan_id": item.client_scan_id,
                "sync_status": "FAILED",
                "reason": "Server could not process this scan",
            })

    return {
        "total": len(results),
        "synced": sum(r["sync_status"] == "SYNCED" for r in results),
        "rejected": sum(r["sync_status"] == "REJECTED" for r in results),
        "failed": sum(r["sync_status"] == "FAILED" for r in results),
        "results": results,
    }
