"""
Inference Engine — core prediction pipeline.

Takes raw network flow features → Stage 1 anomaly score → Stage 2 classification
→ risk score calculation → writes TrafficEvent + triggers Alert to DB.

Models are loaded once at startup and cached in module-level variables.
"""

import logging
import random
from datetime import datetime, timezone
from typing import Optional

import numpy as np

from backend.services.ml_pipeline import (
    FEATURE_COLS, ATTACK_SEVERITY_MAP, preprocess_single,
)
from backend.services.risk_engine import calculate_risk_score
from backend.db.models import TrafficEvent, Alert

logger = logging.getLogger("intrusence.inference")

# ── Model cache (loaded at startup or on first use) ──────────────────────────
_stage1_model = None
_stage2_model = None
_stage2_le = None
_models_loaded = False


def load_models() -> bool:
    """Load both ML models from disk. Returns True if successful."""
    global _stage1_model, _stage2_model, _stage2_le, _models_loaded

    from backend.services import stage1_isolation_forest as s1
    from backend.services import stage2_random_forest as s2

    _stage1_model = s1.load_model()
    _stage2_model, _stage2_le = s2.load_model()
    _models_loaded = _stage1_model is not None and _stage2_model is not None

    if _models_loaded:
        logger.info("Both ML models loaded successfully.")
    else:
        logger.warning("One or both ML models not found. Run train_models.py first.")

    return _models_loaded


def models_loaded() -> bool:
    return _models_loaded


def _severity_to_band(risk_score: float) -> str:
    if risk_score >= 80:
        return "CRITICAL"
    elif risk_score >= 60:
        return "HIGH"
    elif risk_score >= 30:
        return "MEDIUM"
    return "LOW"


def predict_from_features(
    features: dict,
    data_source: str = "live",
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    asset_criticality: float = 3.0,
) -> dict:
    """
    Run full inference pipeline on a single feature dict.

    Returns a result dict (does NOT write to DB).
    """
    if not _models_loaded:
        load_models()

    # Preprocess
    X = preprocess_single(features)

    # Stage 1 — Anomaly Score
    if _stage1_model is not None:
        from backend.services.stage1_isolation_forest import predict_anomaly_score, is_anomaly
        anomaly_score_arr = predict_anomaly_score(_stage1_model, X)
        anomaly_score = float(anomaly_score_arr[0])
        is_anom = bool(is_anomaly(_stage1_model, X)[0])
    else:
        # Fallback if model not trained
        anomaly_score = 0.0
        is_anom = False

    # Stage 2 — Classification
    if _stage2_model is not None and _stage2_le is not None:
        from backend.services.stage2_random_forest import predict as rf_predict
        labels, confidences, _ = rf_predict(_stage2_model, _stage2_le, X)
        predicted_label = labels[0]
        confidence = float(confidences[0])
    else:
        predicted_label = "BENIGN"
        confidence = 0.5

    # Classify every flow. The unsupervised anomaly flag remains an independent
    # risk signal because a benign-only detector can miss known attack classes.
    is_malicious = predicted_label != "BENIGN"
    attack_severity = ATTACK_SEVERITY_MAP.get(predicted_label, 0)

    # Estimate attack frequency (rough proxy from feature values)
    attack_frequency = 0  # No observed per-minute attack count is available in a single flow.

    # Risk Engine
    risk_result = calculate_risk_score(
        attack_severity=attack_severity,
        model_confidence=confidence if is_malicious else 0.0,
        anomaly_score=anomaly_score / 50.0 - 1.0,  # convert 0–100 to the engine’s -1–1 scale
        attack_frequency=attack_frequency,
        asset_criticality=asset_criticality,
    )

    risk_score = int(risk_result["risk_score"])
    severity = _severity_to_band(risk_score)

    return {
        "prediction": "MALICIOUS" if is_malicious else "BENIGN",
        "attack_type": predicted_label if is_malicious else None,
        "confidence": round(confidence, 4),
        "anomaly_score": round(anomaly_score, 2),
        "is_anomaly": is_anom,
        "risk_score": risk_score,
        "risk_components": risk_result["components_normalized"],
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
    session_id: Optional[int] = None,
) -> TrafficEvent:
    """
    Persist a prediction result as a TrafficEvent, and create an Alert if risk_score >= threshold.
    Returns the created TrafficEvent.
    """
    event = TrafficEvent(
        timestamp=datetime.now(timezone.utc),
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
        data_source=result.get("data_source", "live"),
        model_version="v1.0",
        session_id=session_id,
    )
    db.add(event)
    db.flush()  # get event.id before commit

    # Create alert for high-risk events
    if result["risk_score"] >= alert_threshold and result["prediction"] == "MALICIOUS":
        severity = result["severity"]
        description = (
            f"{result.get('attack_type', 'Unknown')} detected from {result.get('source_ip', 'unknown')} "
            f"with {result['confidence']*100:.1f}% confidence. "
            f"Anomaly score: {result['anomaly_score']:.1f}/100. "
            f"Risk score: {result['risk_score']}/100."
        )
        alert = Alert(
            event_id=event.id,
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            protocol=event.protocol,
            attack_type=event.attack_type,
            severity=severity,
            confidence=event.confidence,
            risk_score=event.risk_score,
            description=description,
            status="NEW",
        )
        db.add(alert)

    db.commit()
    return event
