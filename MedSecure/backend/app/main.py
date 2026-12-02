import sqlite3
from io import BytesIO
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.api.custody import router as custody_router
from app.api.incidents import router as incidents_router
from app.api.scans import router as scans_router
from app.api.recalls import router as recalls_router

from app.core.medicine_signing import create_signed_medicine_payload
from app.core.payload import MedicinePayload
from app.core.qr_generator import create_qr_image
from app.core.qr_decoder import decode_qr_image
from app.core.qr_verification import verify_qr_payload
from app.core.scanner_response import build_scanner_response

from app.db.database import get_connection, initialize_database
from app.db.registry import register_unit
from app.db.scans import record_scan
from app.db.incidents import create_or_reuse_scan_incident
from app.db.registry import record_custody_event


ISSUER_KEY_ID = "medsecure-dev-1"


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="MedSecure API",
    description="Anti-counterfeit pharmaceutical verification backend",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(custody_router)
app.include_router(incidents_router)
app.include_router(scans_router)
app.include_router(recalls_router)


class UnitRegistration(BaseModel):
    unit_id: str = Field(min_length=1, max_length=100)
    product_id: str = Field(min_length=1, max_length=100)
    batch_no: str = Field(min_length=1, max_length=100)
    expiry_date: str = Field(min_length=10, max_length=10)


class VerifyJsonRequest(BaseModel):
    qr_payload: Dict[str, Any]
    event: Optional[Dict[str, Any]] = None


@app.get("/")
def home():
    return {"message": "MedSecure backend is running"}


@app.post("/units", status_code=201)
def create_unit(unit: UnitRegistration):
    try:
        result = register_unit(
            unit_id=unit.unit_id,
            product_id=unit.product_id,
            batch_no=unit.batch_no,
            expiry_date=unit.expiry_date,
        )

        return {
            "message": "Medicine unit registered successfully",
            "unit": result,
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="This medicine unit ID already exists",
        )


@app.get("/units/{unit_id}")
def get_unit(unit_id: str):
    with get_connection() as connection:
        unit = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            (unit_id,),
        ).fetchone()

    if unit is None:
        raise HTTPException(
            status_code=404,
            detail="Medicine unit not found",
        )

    return {"unit": dict(unit)}


@app.post("/units/{unit_id}/qr")
def generate_unit_qr(unit_id: str):
    with get_connection() as connection:
        unit = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            (unit_id,),
        ).fetchone()

    if unit is None:
        raise HTTPException(
            status_code=404,
            detail="Medicine unit not found",
        )

    unit = dict(unit)

    try:
        medicine = MedicinePayload(
            issuer_key_id=ISSUER_KEY_ID,
            unit_id=unit["unit_id"],
            product_id=unit["product_id"],
            batch_no=unit["batch_no"],
            expiry=unit["expiry_date"],
        )

        signed_payload = create_signed_medicine_payload(medicine)
        qr_image = create_qr_image(signed_payload)

        image_buffer = BytesIO()
        qr_image.save(image_buffer, format="PNG")
        image_buffer.seek(0)

        return Response(
            content=image_buffer.getvalue(),
            media_type="image/png",
            headers={
                "Content-Disposition": (
                    f'inline; filename="{unit_id}.png"'
                )
            },
        )

    except RuntimeError:
        raise HTTPException(
            status_code=503,
            detail="Signing service is not configured",
        )


@app.post("/verify")
def verify_qr_json(body: VerifyJsonRequest):
    try:
        payload = body.qr_payload

        result = verify_qr_payload(payload)

        create_or_reuse_scan_incident(
            verification_result=result,
            signed_payload=payload,
        )

        record_scan(
            scan_result=result["result"],
            signature_valid=result.get("signature_valid"),
            online_status="ONLINE",
            unit_id=result.get("unit_id"),
        )

        scanner_response = build_scanner_response(result)

        return {
            **result,
            **scanner_response,
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.post("/verify/qr")
async def verify_qr(file: UploadFile = File(...)):
    max_file_size = 5 * 1024 * 1024

    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(
            status_code=400,
            detail="Please upload an image file",
        )

    try:
        image_bytes = await file.read(max_file_size + 1)

        if len(image_bytes) > max_file_size:
            raise HTTPException(
                status_code=413,
                detail="Image file is too large. Maximum size is 5 MB",
            )

        payload = decode_qr_image(image_bytes)

        result = verify_qr_payload(payload)

        create_or_reuse_scan_incident(
            verification_result=result,
            signed_payload=payload,
        )

        record_scan(
            scan_result=result["result"],
            signature_valid=result.get("signature_valid"),
            online_status="ONLINE",
            unit_id=result.get("unit_id"),
        )

        scanner_response = build_scanner_response(result)

        return {
            **result,
            **scanner_response,
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    finally:
        await file.close()

# ============================================================
# MEMBER 4 CONSOLE ADAPTER ROUTES (/api/*)
# ============================================================

@app.get("/api/kpis")
def m4_get_kpis():
    with get_connection() as connection:
        tables = {
            r[0]
            for r in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        units_count = (
            connection.execute("SELECT COUNT(*) FROM units").fetchone()[0]
            if "units" in tables
            else 0
        )
        incidents_count = (
            connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            if "incidents" in tables
            else 0
        )

        scan_table = next(
            (t for t in ("scans", "scan_logs", "qr_scans") if t in tables),
            None,
        )
        verified = 0
        offline = 0
        if scan_table:
            scans = [
                dict(r)
                for r in connection.execute(f"SELECT * FROM {scan_table}").fetchall()
            ]
            verified = sum(1 for s in scans if s.get("scan_result") == "VERIFIED")
            offline = sum(
                1
                for s in scans
                if s.get("online_status") and s.get("online_status") != "ONLINE"
            )

    return {
        "verified_units": verified if verified > 0 else units_count,
        "flagged_units": incidents_count,
        "offline_synced": offline,
    }


@app.get("/api/units/{unit_id}")
def m4_get_unit(unit_id: str):
    with get_connection() as connection:
        unit_row = connection.execute(
            "SELECT * FROM units WHERE unit_id = ?",
            (unit_id,),
        ).fetchone()
        if unit_row is None:
            raise HTTPException(status_code=404, detail="Unit not found")

        events = [
            dict(e)
            for e in connection.execute(
                "SELECT * FROM custody_events WHERE unit_id = ? ORDER BY event_id ASC",
                (unit_id,),
            ).fetchall()
        ]

    unit = dict(unit_row)
    custody_history = [
        {
            "stage": e.get("event_type", "EVENT"),
            "actor": f"{e.get('actor_id', 'SYSTEM')} ({e.get('to_custodian_id') or e.get('from_custodian_id') or ''})".strip(" ()"),
            "time": str(e.get("occurred_at") or "Recorded"),
        }
        for e in events
    ]

    if not custody_history:
        custody_history = [
            {
                "stage": "Registered",
                "actor": "Manufacturer Registry",
                "time": str(unit.get("created_at") or "Verified"),
            }
        ]

    current_state = events[-1]["event_type"] if events else (unit.get("lifecycle_state") or "Custody Pending")

    return {
        "unit_id": unit["unit_id"],
        "medicine": unit.get("product_id", "Registered Medicine"),
        "batch_no": unit.get("batch_no", "N/A"),
        "expiry": unit.get("expiry_date", "N/A"),
        "current_state": current_state,
        "custody_history": custody_history,
    }


@app.get("/api/incidents")
def m4_get_incidents():
    with get_connection() as connection:
        rows = [
            dict(r)
            for r in connection.execute(
                "SELECT * FROM incidents ORDER BY rowid DESC"
            ).fetchall()
        ]

    formatted = []
    for r in rows:
        inc_id = str(r.get("incident_id") or r.get("id") or "INC")
        formatted.append({
            "id": inc_id,
            "unit_id": r.get("unit_id") or "UNKNOWN",
            "attack_type": r.get("incident_type") or r.get("attack_type") or r.get("scan_result") or "Suspicious Scan",
            "summary": r.get("summary") or r.get("reason") or r.get("description") or r.get("message") or "Flagged by MedSecure verification engine.",
            "timestamp": str(r.get("created_at") or r.get("detected_at") or r.get("timestamp") or "Live"),
            "status": str(r.get("status") or "OPEN").upper(),
        })
    return formatted


@app.post("/api/incidents/{incident_id}/quarantine")
def m4_quarantine_incident(incident_id: str):
    with get_connection() as connection:
        cols = [row[1] for row in connection.execute("PRAGMA table_info(incidents)").fetchall()]
        id_col = "incident_id" if "incident_id" in cols else "id"
        connection.execute(
            f"UPDATE incidents SET status = 'QUARANTINED' WHERE {id_col} = ?",
            (incident_id,),
        )
        connection.commit()

    return {"id": incident_id, "status": "QUARANTINED"}

@app.post("/api/custody/advance")
def m4_advance_custody(payload: dict):
    unit_id = payload.get("unit_id")
    checkpoint = payload.get("checkpoint", "DISTRIBUTOR")
    actor_id = payload.get("actor_id", "SCANNER-01")

    if not unit_id:
        raise HTTPException(status_code=400, detail="unit_id is required")

    with get_connection() as connection:
        events = [
            dict(e)
            for e in connection.execute(
                "SELECT * FROM custody_events WHERE unit_id = ? ORDER BY event_id ASC",
                (unit_id,),
            ).fetchall()
        ]

    has_shipped_dist = any(e["event_type"] == "SHIPPED" and e["to_custodian_id"] == "DIST-01" for e in events)
    has_recv_dist = any(e["event_type"] == "RECEIVED_BY_DISTRIBUTOR" for e in events)
    has_shipped_hosp = any(e["event_type"] == "SHIPPED" and e["to_custodian_id"] == "HOSP-01" for e in events)
    has_recv_hosp = any(e["event_type"] == "RECEIVED_BY_HOSPITAL" for e in events)
    has_dispensed = any(e["event_type"] == "DISPENSED" for e in events)
    if has_dispensed:
        return {"advanced": False, "already_dispensed": True}

    try:
        # 1. Manufacturer dispatch or Primary Distributor scan
        if checkpoint == "DISTRIBUTOR":
            if not has_shipped_dist:
                record_custody_event(
                    unit_id=unit_id,
                    event_type="SHIPPED",
                    actor_id="MFR-ADMIN",
                    actor_role="MANUFACTURER",
                    from_custodian_id="MFR-01",
                    to_custodian_id="DIST-01",
                    location_id="PLANT-01",
                    occurred_at=None,
                    idempotency_key=f"auto-ship-dist-{unit_id}",
                )
            if not has_recv_dist:
                record_custody_event(
                    unit_id=unit_id,
                    event_type="RECEIVED_BY_DISTRIBUTOR",
                    actor_id=actor_id,
                    actor_role="DISTRIBUTOR",
                    from_custodian_id="MFR-01",
                    to_custodian_id="DIST-01",
                    location_id="WAREHOUSE-01",
                    occurred_at=None,
                    idempotency_key=f"auto-recv-dist-{unit_id}",
                )

        # 2. Hospital Receiving scan (requires Distributor handoff first)
        elif checkpoint == "HOSPITAL_RECEIVING" and has_recv_dist:
            if not has_shipped_hosp:
                record_custody_event(
                    unit_id=unit_id,
                    event_type="SHIPPED",
                    actor_id="DIST-HUB",
                    actor_role="DISTRIBUTOR",
                    from_custodian_id="DIST-01",
                    to_custodian_id="HOSP-01",
                    location_id="WAREHOUSE-01",
                    occurred_at=None,
                    idempotency_key=f"auto-ship-hosp-{unit_id}",
                )
            if not has_recv_hosp:
                record_custody_event(
                    unit_id=unit_id,
                    event_type="RECEIVED_BY_HOSPITAL",
                    actor_id=actor_id,
                    actor_role="HOSPITAL",
                    from_custodian_id="DIST-01",
                    to_custodian_id="HOSP-01",
                    location_id="HOSPITAL-DOCK-01",
                    occurred_at=None,
                    idempotency_key=f"auto-recv-hosp-{unit_id}",
                )

        # 3. Hospital Dispensing scan (closes lifecycle)
        elif checkpoint == "HOSPITAL_DISPENSING" and has_recv_hosp and not has_dispensed:
            record_custody_event(
                unit_id=unit_id,
                event_type="DISPENSED",
                actor_id=actor_id,
                actor_role="PHARMACY",
                from_custodian_id="HOSP-01",
                to_custodian_id=None,
                location_id="WARD-PHARM-04",
                occurred_at=None,
                idempotency_key=f"auto-dispense-{unit_id}",
            )
    except Exception as err:
        return {"advanced": False, "detail": str(err)}

    return {"advanced": True}