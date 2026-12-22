"""
Inference Engine — core prediction pipeline.

Takes raw network flow features → Stage 1 anomaly score → Stage 2 classification
→ risk score calculation → writes TrafficEvent + triggers Alert to DB.

Models are loaded once at startup and cached in module-level variables.
"""

import logging
from threading import RLock
from backend.services.model_integrity import load_verified
from datetime import datetime, timezone
from typing import Optional

import numpy as np

from backend.services.ml_pipeline import (
    FEATURE_COLS, ATTACK_SEVERITY_MAP, preprocess_single,
)
from backend.services.risk_engine import calculate_risk_score, severity_band
from backend.services.frequency import attack_frequency as count_attacks
from backend.db.models import TrafficEvent, Alert
from backend.services.alert_service import upsert_alert_for_event

logger = logging.getLogger("intrusence.inference")

# ── Model cache (loaded at startup or on first use) ──────────────────────────
_model_lock = RLock()
_bundle = None
_models_loaded = False
_model_error = None


def load_models() -> bool:
    """Publish only a complete, verified bundle, clearing stale state on failure."""
    global _bundle, _models_loaded, _model_error
    from backend.services import ml_pipeline, stage1_isolation_forest as s1, stage2_random_forest as s2

    with _model_lock:
        try:
            _bundle = load_verified(s1.MODEL_PATH, s2.MODEL_PATH, s2.ENCODER_PATH, ml_pipeline.SCALER_PATH)
            if any(item is None for item in _bundle):
                raise ValueError("Incomplete model bundle")
            # Old NumpyIsolationForest artifacts do not have this versioned format.
            s1.validate_model(_bundle[0])
        except Exception as exc:
            _bundle = None
            _models_loaded = False
            _model_error = s1.RETRAIN_MESSAGE
            # Keep the precise manifest/hash failure in local logs for diagnostics.
            # The API still returns the safe, generic retraining guidance.
            logger.error("Model integrity or load failure: %s; %s", exc, _model_error)
            return False
        _models_loaded = True
        _model_error = None
        logger.info("Both ML models and preprocessing artifacts verified and loaded.")
        return True


def models_loaded() -> bool:
    return _models_loaded


def model_load_error() -> str | None:
    return _model_error


def predict_for_write(db, settings, **inputs):
    """Use one timestamp for the history snapshot and the stored event."""
    now = datetime.now(timezone.utc)
    count = count_attacks(db, inputs.get("source_ip"), now, settings.FREQUENCY_WINDOW_SECONDS)
    result = predict_from_features(**inputs, attack_frequency=count, frequency_cap=settings.FREQUENCY_CAP)
    return result, now


def predict_from_features(
    features: dict,
    data_source: str = "dataset",
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    asset_criticality: float = 3.0,
    attack_frequency: int = 0,
    frequency_cap: int = 20,
) -> dict:
    """
    Run full inference pipeline on a single feature dict.

    Returns a result dict (does NOT write to DB).
    """
    from backend.services.stage1_isolation_forest import predict_anomaly_score, is_anomaly
    from backend.services.stage2_random_forest import predict as rf_predict

    with _model_lock:
        if _bundle is None and not load_models():
            raise RuntimeError("Verified models unavailable")
        stage1, stage2, encoder, scaler = _bundle

    X = preprocess_single(features, scaler)
    anomaly_score = float(predict_anomaly_score(stage1, X)[0])
    is_anom = bool(is_anomaly(stage1, X)[0])
    labels, confidences, _ = rf_predict(stage2, encoder, X)
    predicted_label = labels[0]
    confidence = float(confidences[0])

    # Classify every flow. The unsupervised anomaly flag remains an independent
    # risk signal because a benign-only detector can miss known attack classes.
    is_malicious = predicted_label != "BENIGN"
    attack_severity = ATTACK_SEVERITY_MAP.get(predicted_label, 0)

    # Risk Engine
    risk_result = calculate_risk_score(
        attack_severity=attack_severity,
        model_confidence=confidence if is_malicious else 0.0,
        anomaly_score=anomaly_score / 50.0 - 1.0,  # convert 0–100 to the engine’s -1–1 scale
        attack_frequency=attack_frequency,
        frequency_cap=frequency_cap,
        asset_criticality=asset_criticality,
    )

    risk_score = risk_result["risk_score"]
    severity = severity_band(risk_score)

    return {
        "prediction": "MALICIOUS" if is_malicious else "BENIGN",
        "attack_type": predicted_label if is_malicious else None,
        "confidence": round(confidence, 4),
        "anomaly_score": round(anomaly_score, 2),
        "is_anomaly": is_anom,
        "risk_score": risk_score,
        "risk_components": risk_result["risk_components"],
        "severity": severity,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "data_source": data_source,
    }


def write_event_to_db(
    db,
    result: dict,
    packet_count: Optional[int] = None,
    byte_count: Optional[int] = None,
    source_port: Optional[int] = None,
    destination_port: Optional[int] = None,
    alert_threshold: int = 30,
    alert_dedup_window_seconds: int = 300,
    session_id: Optional[int] = None,
    timestamp: Optional[datetime] = None,
) -> TrafficEvent:
    """
    Persist a prediction result as a TrafficEvent, and create an Alert if risk_score >= threshold.
    Returns the created TrafficEvent.
    """
    event = TrafficEvent(
        timestamp=timestamp or datetime.now(timezone.utc),
        source_ip=result.get("source_ip"),
        destination_ip=result.get("destination_ip"),
        source_port=source_port,
        destination_port=destination_port,
        protocol=result.get("protocol", "TCP"),
        packet_count=packet_count,
        byte_count=byte_count,
        is_anomaly=result.get("is_anomaly"),
        prediction=result["prediction"],
        attack_type=result.get("attack_type"),
        confidence=result["confidence"],
        risk_score=result["risk_score"],
        risk_components=result.get("risk_components"),
        severity=result["severity"],
        data_source=result.get("data_source", "dataset"),
        model_version="v1.0",
        session_id=session_id,
    )
    db.add(event)
    db.flush()  # get event.id before commit

    # Always aggregate malicious repeats of an already-open alert.
    # The threshold applies only when creating a fresh alert.
    if result["prediction"] == "MALICIOUS":
        upsert_alert_for_event(
            db=db, event=event, threshold=alert_threshold,
            window_seconds=alert_dedup_window_seconds,
        )

    db.commit()
    return event
