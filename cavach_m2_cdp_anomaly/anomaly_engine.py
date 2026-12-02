from __future__ import annotations

import math
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple


LOCATION_COORDS_KM: Dict[str, Tuple[float, float]] = {
    "MANUFACTURER_PLANT_MYSURU": (12.2958, 76.6394),
    "BENGALURU_REGIONAL_HUB": (12.9716, 77.5946),
    "MYSURU_CENTRAL_HOSPITAL": (12.3051, 76.6551),
    "BENGALURU_SPECIALTY_HOSPITAL": (12.9279, 77.6271),
    "CITY_RETAIL_PHARMACY": (12.3118, 76.6529),
    "HUBBALLI_DISTRIBUTOR": (15.3647, 75.1240),
}

ALLOWED_CUSTODY_TRANSITIONS: Set[Tuple[str, str, str]] = {
    ("CREATED", "MANUFACTURED", "MANUFACTURER"),
    ("MANUFACTURED", "IN_TRANSIT", "LOGISTICS_3PL"),
    ("MANUFACTURED", "AT_DISTRIBUTOR", "PRIMARY_DISTRIBUTOR"),
    ("IN_TRANSIT", "AT_DISTRIBUTOR", "PRIMARY_DISTRIBUTOR"),
    ("AT_DISTRIBUTOR", "IN_TRANSIT", "LOGISTICS_3PL"),
    ("AT_DISTRIBUTOR", "AT_DISTRIBUTOR", "SECONDARY_DISTRIBUTOR"),
    ("AT_DISTRIBUTOR", "AT_HOSPITAL", "HOSPITAL_RECEIVING"),
    ("IN_TRANSIT", "AT_HOSPITAL", "HOSPITAL_RECEIVING"),
    ("AT_HOSPITAL", "AT_DISTRIBUTOR", "HOSPITAL_RECEIVING"),
    ("AT_HOSPITAL", "DISPENSED", "HOSPITAL_DISPENSING"),
    ("DISPENSED", "CONSUMED", "HOSPITAL_DISPENSING"),
    ("DISPENSED", "DESTROYED", "REGULATOR_OR_PHARMACIST"),
}

ALLOWED_SCAN_ROLES: Set[str] = {
    "MANUFACTURER",
    "LOGISTICS_3PL",
    "PRIMARY_DISTRIBUTOR",
    "SECONDARY_DISTRIBUTOR",
    "HOSPITAL_RECEIVING",
    "HOSPITAL_DISPENSING",
    "REGULATOR_OR_PHARMACIST",
    "PATIENT_VERIFIER",
}


def _parse_iso_timestamp(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        normalized = ts.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _extract_event_timestamp(record: Dict[str, Any]) -> Optional[datetime]:
    return _parse_iso_timestamp(
        record.get("client_timestamp")
        or record.get("timestamp")
        or record.get("scanned_at")
        or record.get("created_at")
    )


def _haversine_km(coord_a: Tuple[float, float], coord_b: Tuple[float, float]) -> float:
    lat1, lon1 = map(math.radians, coord_a)
    lat2, lon2 = map(math.radians, coord_b)
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = (math.sin(dlat / 2.0) ** 2) + math.cos(lat1) * math.cos(lat2) * (math.sin(dlon / 2.0) ** 2)
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))
    return 6371.0 * c


@dataclass
class AnomalyConfig:
    max_plausible_speed_kmh: float = 160.0
    max_clock_skew_seconds: float = 300.0
    duplicate_scan_window_seconds: float = 120.0
    min_clone_distance_km: float = 15.0


class AnomalyDetectionEngine:
    def __init__(
        self,
        config: Optional[AnomalyConfig] = None,
        location_coords: Optional[Dict[str, Tuple[float, float]]] = None,
        allowed_transitions: Optional[Set[Tuple[str, str, str]]] = None,
    ) -> None:
        self.config = config or AnomalyConfig()
        self.location_coords = dict(location_coords or LOCATION_COORDS_KM)
        self.allowed_transitions = set(allowed_transitions or ALLOWED_CUSTODY_TRANSITIONS)

    def _build_incident(
        self,
        payload: Dict[str, Any],
        attack_type: str,
        severity: str,
        disposition: str,
        reason: str,
        evidence_summary: str,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        mapped_severity = "HIGH" if severity == "CRITICAL" else severity
        now_iso = payload.get("server_received_at") or datetime.now(timezone.utc).isoformat()
        return {
            "incident_id": f"INC-{uuid.uuid4().hex[:8].upper()}",
            "unit_id": payload.get("unit_id", "UNKNOWN_UNIT"),
            "product_id": payload.get("product_id", "UNKNOWN_PRODUCT"),
            "issuer_key_id": payload.get("issuer_key_id", "UNKNOWN_ISSUER_KEY"),
            "schema_version": payload.get("schema_version", "1.0"),
            "attack_type": attack_type,
            "severity": mapped_severity,
            "disposition": disposition,
            "status": "OPEN",
            "actor_role": payload.get("actor_role", "UNKNOWN_ROLE"),
            "location": payload.get("location", "UNKNOWN_LOCATION"),
            "device_id": payload.get("device_id"),
            "client_timestamp": payload.get("client_timestamp") or payload.get("timestamp") or payload.get("scanned_at"),
            "created_at": now_iso,
            "reason": reason,
            "evidence_summary": evidence_summary,
            "details": extra or {},
        }

    def evaluate_event(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        event_kind = str(payload.get("event_kind", "SCAN_ONLY")).upper()
        actor_role = str(payload.get("actor_role", "PATIENT_VERIFIER")).upper()
        location = str(payload.get("location", "UNKNOWN_LOCATION")).upper()
        current_state = str(payload.get("current_state", "MANUFACTURED")).upper()
        target_state_raw = payload.get("target_state")
        target_state = str(target_state_raw).upper() if target_state_raw else None

        cdp_status = str(payload.get("cdp_status", "PASS")).upper()
        is_offline_sync = bool(payload.get("is_offline_sync", False))

        # Support both boolean signature_valid and Member 1's signature_result (PASS/FAIL/UNKNOWN)
        sig_result_raw = payload.get("signature_result")
        if sig_result_raw is not None:
            signature_valid = str(sig_result_raw).upper() == "PASS"
        else:
            signature_valid = bool(payload.get("signature_valid", True))

        previous_scans: List[Dict[str, Any]] = list(payload.get("previous_scans") or [])
        previous_custody: List[Dict[str, Any]] = list(payload.get("previous_custody_events") or [])

        client_dt = _extract_event_timestamp(payload)
        server_dt = _parse_iso_timestamp(payload.get("server_received_at")) or datetime.now(timezone.utc)

        flags: List[Dict[str, Any]] = []
        incidents: List[Dict[str, Any]] = []
        recommended_action = "ALLOW"
        custody_mutation_allowed = False
        block_custody_mutation = False
        state_violation_already_flagged = False

        def add_finding(
            attack_type: str,
            severity: str,
            disposition: str,
            reason: str,
            evidence_summary: str,
            extra: Optional[Dict[str, Any]] = None,
            blocks_mutation: bool = False,
        ) -> None:
            nonlocal recommended_action, block_custody_mutation
            mapped_sev = "HIGH" if severity == "CRITICAL" else severity
            flags.append(
                {
                    "attack_type": attack_type,
                    "severity": mapped_sev,
                    "disposition": disposition,
                    "reason": reason,
                }
            )
            incidents.append(
                self._build_incident(
                    payload=payload,
                    attack_type=attack_type,
                    severity=severity,
                    disposition=disposition,
                    reason=reason,
                    evidence_summary=evidence_summary,
                    extra=extra,
                )
            )
            if blocks_mutation or disposition == "QUARANTINE_CANDIDATE" or severity == "CRITICAL":
                block_custody_mutation = True

            if disposition == "QUARANTINE_CANDIDATE" or severity == "CRITICAL":
                recommended_action = "QUARANTINE_AND_ALERT"
            elif disposition == "REVIEW" and recommended_action == "ALLOW":
                recommended_action = "ROUTE_TO_REVIEW"
            elif disposition == "ALERT" and recommended_action in ("ALLOW", "ROUTE_TO_REVIEW"):
                recommended_action = "FLAG_AND_ALERT"

        # 1. Cryptographic signature check
        if not signature_valid:
            add_finding(
                attack_type="FAKE_OR_INVALID_SIGNATURE",
                severity="CRITICAL",
                disposition="QUARANTINE_CANDIDATE",
                reason="Unit digital signature failed verification against issuer public key.",
                evidence_summary=f"issuer_key_id={payload.get('issuer_key_id')} failed signature check at {location}.",
                blocks_mutation=True,
            )

        # 2. Clock skew & late offline event handling
        clock_skew_detected = False
        if client_dt is not None:
            skew_sec = abs((server_dt - client_dt).total_seconds())
            future_drift_sec = (client_dt - server_dt).total_seconds()
            if future_drift_sec > self.config.max_clock_skew_seconds:
                clock_skew_detected = True
                add_finding(
                    attack_type="CLIENT_CLOCK_SKEW_OR_TIMESTAMP_CONFLICT",
                    severity="MEDIUM",
                    disposition="REVIEW",
                    reason="Client event timestamp is significantly ahead of server receipt time.",
                    evidence_summary=(
                        f"client_timestamp={client_dt.isoformat()} vs server_received_at={server_dt.isoformat()} "
                        f"(future_drift={future_drift_sec:.1f}s, offline_sync={is_offline_sync})."
                    ),
                    extra={"future_drift_seconds": round(future_drift_sec, 1), "is_offline_sync": is_offline_sync},
                )
            elif not is_offline_sync and skew_sec > 3600.0:
                clock_skew_detected = True
                add_finding(
                    attack_type="UNEXPECTED_TIMESTAMP_DRIFT",
                    severity="LOW",
                    disposition="REVIEW",
                    reason="Non-offline event arrived with large timestamp difference from server clock.",
                    evidence_summary=f"skew_seconds={skew_sec:.1f}s at {location} by {actor_role}.",
                )

        # 3. CDP copy/reprint check
        if cdp_status == "SUSPECT_COPY":
            add_finding(
                attack_type="QR_CLONING_OR_SUSPECT_CDP_REPRINT",
                severity="HIGH",
                disposition="QUARANTINE_CANDIDATE",
                reason="Experimental CDP check flagged degraded print/reproduction signature.",
                evidence_summary=f"cdp_status=SUSPECT_COPY during {event_kind} at {location}.",
                blocks_mutation=True,
            )

        # 4. Recalled / Quarantined state protection
        if current_state in ("RECALLED", "QUARANTINED") and event_kind == "CUSTODY_TRANSITION":
            state_violation_already_flagged = True
            add_finding(
                attack_type=f"TRANSITION_ON_{current_state}_UNIT",
                severity="HIGH",
                disposition="QUARANTINE_CANDIDATE",
                reason=f"Cannot perform custody transition on a {current_state} unit.",
                evidence_summary=f"Attempted {target_state} on {current_state} unit {payload.get('unit_id')} at {location}.",
                blocks_mutation=True,
            )

        # 5. Expected recipient diversion check (blocks custody mutation)
        expected_recipient = payload.get("expected_recipient")
        if expected_recipient and str(expected_recipient).upper() != location:
            add_finding(
                attack_type="RECIPIENT_MISMATCH_DIVERSION",
                severity="HIGH",
                disposition="ALERT",
                reason="Scan/receipt location does not match the expected recipient node.",
                evidence_summary=f"Expected {expected_recipient}, but event occurred at {location}.",
                blocks_mutation=True,
            )

        # 6. Post-DISPENSED refill / regression protection
        if current_state == "DISPENSED":
            if event_kind == "CUSTODY_TRANSITION" and target_state == "DISPENSED":
                state_violation_already_flagged = True
                add_finding(
                    attack_type="REFILLED_OR_REUSED_CONTAINER_REDISPENSE",
                    severity="CRITICAL",
                    disposition="QUARANTINE_CANDIDATE",
                    reason="Attempted to dispense a unit that is already marked DISPENSED (non-dispensable).",
                    evidence_summary=(
                        f"Unit {payload.get('unit_id')} is already DISPENSED; repeat dispensing attempt at {location} "
                        "may indicate empty container refill/reuse or duplicate scan."
                    ),
                    blocks_mutation=True,
                )
            elif event_kind == "CUSTODY_TRANSITION" and target_state not in ("CONSUMED", "DESTROYED", None):
                state_violation_already_flagged = True
                add_finding(
                    attack_type="POST_DISPENSE_STATE_REGRESSION",
                    severity="HIGH",
                    disposition="ALERT",
                    reason="Attempted to transition a DISPENSED unit back into active supply/custody.",
                    evidence_summary=f"current_state=DISPENSED, requested target_state={target_state} at {location}.",
                    blocks_mutation=True,
                )

        # 7. Custody transition vs Scan-only logic (avoids duplicate alerts if already blocked above)
        if event_kind == "CUSTODY_TRANSITION":
            if not target_state:
                add_finding(
                    attack_type="MALFORMED_CUSTODY_EVENT",
                    severity="MEDIUM",
                    disposition="REVIEW",
                    reason="Custody transition requested without target_state.",
                    evidence_summary=f"actor_role={actor_role}, current_state={current_state}.",
                    blocks_mutation=True,
                )
            elif not state_violation_already_flagged:
                transition_tuple = (current_state, target_state, actor_role)
                if transition_tuple in self.allowed_transitions:
                    custody_mutation_allowed = True
                else:
                    disposition = "REVIEW" if (is_offline_sync or clock_skew_detected) else "ALERT"
                    add_finding(
                        attack_type="SUPPLY_CHAIN_DIVERSION_OR_UNAUTHORIZED_TRANSITION",
                        severity="HIGH",
                        disposition=disposition,
                        reason="Custody transition or actor role is not in the allowed transition set.",
                        evidence_summary=(
                            f"Attempted ({current_state} -> {target_state}) by role={actor_role} at {location} "
                            f"(is_offline_sync={is_offline_sync})."
                        ),
                        extra={
                            "current_state": current_state,
                            "target_state": target_state,
                            "actor_role": actor_role,
                        },
                        blocks_mutation=True,
                    )
        else:
            custody_mutation_allowed = False
            if actor_role not in ALLOWED_SCAN_ROLES:
                add_finding(
                    attack_type="UNKNOWN_SCANNER_ROLE",
                    severity="MEDIUM",
                    disposition="REVIEW",
                    reason="Verification scan performed by an unrecognized actor role.",
                    evidence_summary=f"actor_role={actor_role} at {location}.",
                )

        combined_history: List[Dict[str, Any]] = []
        for s in previous_scans:
            combined_history.append({**s, "_source": "scan"})
        for c in previous_custody:
            combined_history.append({**c, "_source": "custody"})

        # 8. Device sequence monotonicity check (offline replay / out-of-order device_seq)
        device_id = payload.get("device_id")
        device_seq = payload.get("device_seq")
        if device_id is not None and device_seq is not None:
            same_device_seqs = [
                int(h["device_seq"])
                for h in combined_history
                if h.get("device_id") == device_id and h.get("device_seq") is not None
            ]
            if same_device_seqs:
                max_prev_seq = max(same_device_seqs)
                if int(device_seq) <= max_prev_seq:
                    add_finding(
                        attack_type="DEVICE_SEQUENCE_REGRESSION_OR_REPLAY",
                        severity="MEDIUM",
                        disposition="REVIEW",
                        reason="Incoming device_seq is not greater than the highest previously seen sequence for this device.",
                        evidence_summary=f"device_id={device_id} sent device_seq={device_seq} (max_previous={max_prev_seq}).",
                        extra={"device_id": device_id, "device_seq": int(device_seq), "max_previous_seq": max_prev_seq},
                    )

        # 9. Impossible travel / simultaneous QR cloning velocity check
        if client_dt is not None and location in self.location_coords:
            curr_coord = self.location_coords[location]
            for prev in combined_history:
                prev_loc = str(prev.get("location", "")).upper()
                prev_dt = _extract_event_timestamp(prev)
                if prev_dt is None or prev_loc not in self.location_coords or prev_loc == location:
                    continue

                prev_coord = self.location_coords[prev_loc]
                dist_km = _haversine_km(prev_coord, curr_coord)
                dt_seconds = abs((client_dt - prev_dt).total_seconds())

                if dist_km > self.config.min_clone_distance_km:
                    if dt_seconds == 0:
                        disp = "REVIEW" if is_offline_sync else "ALERT"
                        add_finding(
                            attack_type="QR_CLONING_OR_IMPOSSIBLE_TRAVEL",
                            severity="HIGH",
                            disposition=disp,
                            reason="Simultaneous unit activity detected across distant locations.",
                            evidence_summary=(
                                f"Simultaneous scans (0.0 min apart) {dist_km:.1f} km apart between "
                                f"{prev_loc} and {location} (offline_sync={is_offline_sync})."
                            ),
                            extra={
                                "from_location": prev_loc,
                                "to_location": location,
                                "distance_km": round(dist_km, 2),
                                "elapsed_seconds": 0.0,
                                "implied_speed_kmh": None,
                            },
                            blocks_mutation=not is_offline_sync,
                        )
                    else:
                        speed_kmh = (dist_km / dt_seconds) * 3600.0
                        if speed_kmh > self.config.max_plausible_speed_kmh:
                            disp = "REVIEW" if is_offline_sync else "ALERT"
                            add_finding(
                                attack_type="QR_CLONING_OR_IMPOSSIBLE_TRAVEL",
                                severity="HIGH",
                                disposition=disp,
                                reason="Unit activity occurred across distant locations faster than plausible transit.",
                                evidence_summary=(
                                    f"Distance {dist_km:.1f} km between {prev_loc} and {location} in "
                                    f"{dt_seconds / 60.0:.1f} min (implied speed ~{speed_kmh:.1f} km/h; offline_sync={is_offline_sync})."
                                ),
                                extra={
                                    "from_location": prev_loc,
                                    "to_location": location,
                                    "distance_km": round(dist_km, 2),
                                    "elapsed_seconds": round(dt_seconds, 1),
                                    "implied_speed_kmh": round(speed_kmh, 2),
                                },
                                blocks_mutation=not is_offline_sync,
                            )

        # 10. High-frequency duplicate scan burst check
        if client_dt is not None and previous_scans:
            recent_same_window = 0
            for s in previous_scans:
                s_dt = _extract_event_timestamp(s)
                if s_dt is not None:
                    delta = abs((client_dt - s_dt).total_seconds())
                    if delta <= self.config.duplicate_scan_window_seconds:
                        recent_same_window += 1
            if recent_same_window >= 3:
                add_finding(
                    attack_type="HIGH_FREQUENCY_SCAN_BURST",
                    severity="LOW",
                    disposition="REVIEW",
                    reason="Multiple scans recorded within a short window; verify if manual re-scan or cloning probe.",
                    evidence_summary=(
                        f"{recent_same_window} prior scans within {self.config.duplicate_scan_window_seconds}s "
                        f"for unit {payload.get('unit_id')}."
                    ),
                )

        if block_custody_mutation:
            custody_mutation_allowed = False

        highest_severity = "NONE"
        severity_rank = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
        for f in flags:
            if severity_rank.get(f["severity"], 0) > severity_rank.get(highest_severity, 0):
                highest_severity = f["severity"]

        return {
            "unit_id": payload.get("unit_id"),
            "product_id": payload.get("product_id"),
            "issuer_key_id": payload.get("issuer_key_id"),
            "schema_version": payload.get("schema_version", "1.0"),
            "event_kind": event_kind,
            "is_suspicious": len(flags) > 0,
            "highest_severity": highest_severity,
            "recommended_action": recommended_action,
            "custody_mutation_allowed": custody_mutation_allowed,
            "idempotency_key": payload.get("idempotency_key"),
            "device_id": device_id,
            "device_seq": device_seq,
            "flags": flags,
            "incidents": incidents,
        }