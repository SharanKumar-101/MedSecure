from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import cv2
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from anomaly_engine import AnomalyDetectionEngine
from cdp_analyzer import SimulatedCdpEngine


app = FastAPI(
    title="MedSecure Member 2 — Simulated CDP & Anomaly Detection Service",
    version="1.1.0",
    description="Provides Level A simulated copy-detection scoring and custody/scan anomaly & incident evaluation.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

STORE_DIR = Path("./cdp_store")
STORE_DIR.mkdir(parents=True, exist_ok=True)
INCIDENTS_FILE = STORE_DIR / "incidents.json"
IDEMPOTENCY_FILE = STORE_DIR / "idempotency_cache.json"

cdp_engine = SimulatedCdpEngine(store_path=str(STORE_DIR))
anomaly_engine = AnomalyDetectionEngine()


def _load_json_file(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[STORE WARN] Could not read {path.name}: {exc}")
        return default


def _save_json_file(path: Path, data: Any) -> None:
    try:
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception as exc:
        print(f"[STORE WARN] Could not write {path.name}: {exc}")


PROCESSED_IDEMPOTENCY_KEYS: Dict[str, Dict[str, Any]] = _load_json_file(IDEMPOTENCY_FILE, {})
INCIDENT_LOG: List[Dict[str, Any]] = _load_json_file(INCIDENTS_FILE, [])


class GenerateCdpRequest(BaseModel):
    template_id: Optional[str] = None
    seed_input: Optional[str | int] = None
    size: int = Field(default=256, ge=128, le=1024)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    include_base64: bool = Field(default=False, description="Set true if caller needs PNG base64 string")


class SimulateCopyRequest(BaseModel):
    template_id: str
    profile: str = Field(
        default="photocopy_reprint",
        description="clean_scan | photocopy_reprint | low_res_reprint | screen_photo",
    )
    custom_params: Dict[str, Any] = Field(default_factory=dict)
    include_base64: bool = Field(default=False, description="Set true if caller needs simulated PNG base64")


class EvaluateCdpBase64Request(BaseModel):
    image_base64: str
    template_id: Optional[str] = None
    allow_auto_generate: bool = False
    fallback_seed: Optional[str | int] = None


class AnomalyEvaluateRequest(BaseModel):
    event_kind: str = Field(default="SCAN_ONLY", description="SCAN_ONLY or CUSTODY_TRANSITION")
    unit_id: str
    product_id: str = "PROD-DEFAULT"
    issuer_key_id: str = "KEY-MFG-01"
    schema_version: str = "1.0"

    actor_role: str = "PATIENT_VERIFIER"
    location: str = "MYSURU_CENTRAL_HOSPITAL"
    expected_recipient: Optional[str] = None
    current_state: str = "AT_HOSPITAL"
    target_state: Optional[str] = None

    device_id: Optional[str] = None
    client_timestamp: Optional[str] = None
    timestamp: Optional[str] = None
    scanned_at: Optional[str] = None
    server_received_at: Optional[str] = None
    is_offline_sync: bool = False
    device_seq: Optional[int] = None
    idempotency_key: Optional[str] = None

    cdp_status: Optional[str] = "PASS"
    signature_valid: bool = True
    signature_result: Optional[str] = Field(default=None, description="Optional PASS | FAIL | UNKNOWN")

    previous_scans: List[Dict[str, Any]] = Field(default_factory=list)
    previous_custody_events: List[Dict[str, Any]] = Field(default_factory=list)


class UpdateIncidentStatusRequest(BaseModel):
    status: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED"]


@app.get("/health")
def health_check() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "MedSecure Member 2",
        "module": "member_2_cdp_and_anomaly",
        "stored_cdp_templates": len(cdp_engine.templates),
        "recorded_incidents": len(INCIDENT_LOG),
    }


@app.post("/cdp/generate")
def generate_cdp_template(req: GenerateCdpRequest) -> Dict[str, Any]:
    try:
        return cdp_engine.generate_pattern(
            template_id=req.template_id,
            seed_input=req.seed_input,
            size=req.size,
            metadata=req.metadata,
            persist=True,
            include_base64=req.include_base64,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/cdp/templates")
def list_cdp_templates() -> Dict[str, Any]:
    items = []
    for tid, tpl in cdp_engine.templates.items():
        items.append(
            {
                "template_id": tid,
                "seed": tpl.seed,
                "size": tpl.size,
                "fingerprint_sha256": tpl.fingerprint_sha256,
                "reference_sharpness": round(tpl.reference_sharpness, 3),
                "reference_noise": round(tpl.reference_noise, 3),
                "metadata": tpl.metadata,
            }
        )
    return {"count": len(items), "templates": items}


@app.post("/cdp/simulate-copy")
def simulate_copy(req: SimulateCopyRequest) -> Dict[str, Any]:
    try:
        sim_gray, transform_info = cdp_engine.simulate_copy_transformation(
            template_id=req.template_id,
            profile=req.profile,
            custom_params=req.custom_params,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    eval_res = cdp_engine.evaluate_candidate(sim_gray, template_id=req.template_id)
    response: Dict[str, Any] = {
        "transformation": transform_info,
        "evaluation": eval_res,
    }
    if req.include_base64:
        _, png_buf = cv2.imencode(".png", sim_gray)
        response["simulated_image_png_base64"] = base64.b64encode(png_buf.tobytes()).decode("ascii")
    return response


@app.post("/cdp/evaluate-upload")
async def evaluate_cdp_upload(
    file: UploadFile = File(...),
    template_id: Optional[str] = Form(default=None),
    allow_auto_generate: bool = Form(default=False),
    fallback_seed: Optional[str] = Form(default=None),
) -> Dict[str, Any]:
    raw_bytes = await file.read()
    gray = cdp_engine.decode_image_bytes(raw_bytes)
    seed_val: Optional[str | int] = fallback_seed
    if seed_val is not None and seed_val.isdigit():
        seed_val = int(seed_val)
    return cdp_engine.evaluate_candidate(
        gray,
        template_id=template_id,
        allow_auto_generate=allow_auto_generate,
        fallback_seed=seed_val,
    )


@app.post("/analyze-cdp")
async def analyze_cdp_contract_route(
    file: UploadFile = File(...),
    template_id: Optional[str] = Form(default=None),
    unit_id: Optional[str] = Form(default=None),
    product_id: Optional[str] = Form(default="PROD-DEFAULT"),
    issuer_key_id: Optional[str] = Form(default="KEY-MFG-01"),
    actor_role: Optional[str] = Form(default="PATIENT_VERIFIER"),
    location: Optional[str] = Form(default="MYSURU_CENTRAL_HOSPITAL"),
    device_id: Optional[str] = Form(default=None),
    allow_auto_generate: bool = Form(default=False),
) -> Dict[str, Any]:
    raw_bytes = await file.read()
    gray = cdp_engine.decode_image_bytes(raw_bytes)
    res = cdp_engine.evaluate_candidate(
        gray,
        template_id=template_id,
        allow_auto_generate=allow_auto_generate,
        fallback_seed=unit_id,
    )

    incident = None
    if res.get("cdp_status") == "SUSPECT_COPY":
        eval_out = anomaly_engine.evaluate_event(
            {
                "event_kind": "SCAN_ONLY",
                "unit_id": unit_id or template_id or "UNKNOWN_UNIT",
                "product_id": product_id or "PROD-DEFAULT",
                "issuer_key_id": issuer_key_id or "KEY-MFG-01",
                "actor_role": actor_role or "PATIENT_VERIFIER",
                "location": location or "MYSURU_CENTRAL_HOSPITAL",
                "device_id": device_id,
                "cdp_status": "SUSPECT_COPY",
            }
        )
        if eval_out["incidents"]:
            incident = eval_out["incidents"][0]
            INCIDENT_LOG.append(incident)
            _save_json_file(INCIDENTS_FILE, INCIDENT_LOG)

    return {**res, "incident": incident}


@app.post("/cdp/evaluate-base64")
def evaluate_cdp_base64(req: EvaluateCdpBase64Request) -> Dict[str, Any]:
    try:
        raw_b64 = req.image_base64.split(",")[-1].strip()
        raw_bytes = base64.b64decode(raw_b64, validate=False)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid base64 image: {exc}") from exc

    gray = cdp_engine.decode_image_bytes(raw_bytes)
    return cdp_engine.evaluate_candidate(
        gray,
        template_id=req.template_id,
        allow_auto_generate=req.allow_auto_generate,
        fallback_seed=req.fallback_seed,
    )


@app.post("/anomaly/evaluate")
def evaluate_anomaly(req: AnomalyEvaluateRequest) -> Dict[str, Any]:
    if req.idempotency_key and req.idempotency_key in PROCESSED_IDEMPOTENCY_KEYS:
        cached = dict(PROCESSED_IDEMPOTENCY_KEYS[req.idempotency_key])
        cached["idempotent_replay"] = True
        return cached

    result = anomaly_engine.evaluate_event(req.model_dump())
    result["idempotent_replay"] = False

    if result["incidents"]:
        INCIDENT_LOG.extend(result["incidents"])
        _save_json_file(INCIDENTS_FILE, INCIDENT_LOG)

    if req.idempotency_key:
        PROCESSED_IDEMPOTENCY_KEYS[req.idempotency_key] = result
        _save_json_file(IDEMPOTENCY_FILE, PROCESSED_IDEMPOTENCY_KEYS)

    return result


@app.get("/incidents")
def get_incidents(
    unit_id: Optional[str] = None,
    status: Optional[str] = None,
) -> Dict[str, Any]:
    filtered = INCIDENT_LOG
    if unit_id:
        filtered = [inc for inc in filtered if inc.get("unit_id") == unit_id]
    if status:
        status_upper = status.upper()
        filtered = [inc for inc in filtered if str(inc.get("status", "")).upper() == status_upper]
    return {"count": len(filtered), "incidents": filtered}


@app.patch("/incidents/{incident_id}")
def update_incident_status(incident_id: str, req: UpdateIncidentStatusRequest) -> Dict[str, Any]:
    for inc in INCIDENT_LOG:
        if inc.get("incident_id") == incident_id:
            inc["status"] = req.status
            _save_json_file(INCIDENTS_FILE, INCIDENT_LOG)
            return {"updated": True, "incident": inc}
    raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8002, reload=True)