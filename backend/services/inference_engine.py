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
import joblib
from threading import RLock

from backend.services.ml_pipeline import (
    FEATURE_COLS, ATTACK_SEVERITY_MAP, SCALER_PATH,
)
from backend.services.risk_engine import calculate_risk_score
from backend.db.models import TrafficEvent, Alert

logger = logging.getLogger("ainids.inference")

# ── Model cache (loaded at startup or on first use) ──────────────────────────
_bundle = None
_model_lock = RLock()


class ModelUnavailableError(RuntimeError):
    """Required detection artifacts are absent or unusable."""


def load_models() -> bool:
    """Validate a complete candidate bundle before publishing it."""
    global _bundle
    from backend.services import stage1_isolation_forest as s1
    from backend.services import stage2_random_forest as s2
    with _model_lock:
        try:
            stage1 = s1.load_model()
            stage2, encoder = s2.load_model()
            if stage1 is None or stage2 is None or encoder is None or not SCALER_PATH.is_file():
                raise ModelUnavailableError("Required model artifacts missing")
            scaler = joblib.load(SCALER_PATH)
            probe = scaler.transform(np.zeros((1, len(FEATURE_COLS)), dtype=np.float32))
            if probe.shape != (1, len(FEATURE_COLS)) or not np.isfinite(probe).all():
                raise ValueError("Invalid scaler output")
            scores = s1.predict_anomaly_score(stage1, probe)
            labels, confidence, _ = s2.predict(stage2, encoder, probe)
            if not np.isfinite(scores).all() or not np.isfinite(confidence).all() or len(labels) != 1:
                raise ValueError("Invalid model output")
            _bundle = (stage1, stage2, encoder, scaler)
            return True
        except Exception:
            logger.exception("Model load failed; retaining any previously validated bundle")
            return False


def models_loaded() -> bool:
    return _bundle is not None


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
    if _bundle is None:
        load_models()
    bundle = _bundle
    if bundle is None:
        raise ModelUnavailableError("Detection unavailable; train or restore the models")
    stage1, stage2, encoder, scaler = bundle
    missing = set(FEATURE_COLS) - features.keys()
    if missing:
        raise ValueError(f"Missing {len(missing)} required features")
    try:
        row = np.array([float(features[col]) for col in FEATURE_COLS], dtype=np.float64)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Features must contain finite numeric values") from exc
    if not np.isfinite(row).all() or (np.abs(row) > 1e12).any():
        raise ValueError("Features must be finite and within supported bounds")
    from backend.services.stage1_isolation_forest import predict_anomaly_score, is_anomaly
    from backend.services.stage2_random_forest import predict as classify
    try:
        X = scaler.transform(row.reshape(1, -1))
        if not np.isfinite(X).all():
            raise ValueError("Nonfinite scaled features")
        anomaly_score = float(predict_anomaly_score(stage1, X)[0])
        is_anom = bool(is_anomaly(stage1, X)[0])
        labels, confidences, _ = classify(stage2, encoder, X)
        predicted_label = str(labels[0])
        confidence = float(confidences[0])
        if not np.isfinite([anomaly_score, confidence]).all() or not 0 <= confidence <= 1:
            raise ValueError("Invalid prediction output")
    except Exception as exc:
        logger.exception("Detection failed")
        raise ModelUnavailableError("Detection pipeline failed") from exc

    is_malicious = predicted_label != "BENIGN"
    attack_severity = ATTACK_SEVERITY_MAP.get(predicted_label, 0)

    # Estimate attack frequency (rough proxy from feature values)
    attack_frequency = min(int(features.get("Total Fwd Packets", 5)), 100)

    # Risk Engine
    risk_result = calculate_risk_score(
        attack_severity=attack_severity,
        model_confidence=confidence if is_malicious else 0.0,
        anomaly_score=anomaly_score / 100.0,  # normalize back to 0-1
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
        prediction=result["prediction"],
        attack_type=result.get("attack_type"),
        confidence=result["confidence"],
        risk_score=result["risk_score"],
        risk_components=result.get("risk_components"),
        severity=result["severity"],
        data_source=result.get("data_source", "live"),
        model_version="v1.0",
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
